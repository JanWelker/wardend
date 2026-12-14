package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/testutil/fakeoidc"
)

// ssoOrgIdentifier is what the server returns for an unknown organization
// ("domain/sso/verified"); the web vault appends it to the OIDC state.
const ssoOrgIdentifier = "00000000-01DC-01DC-01DC-000000000000"

// fakeOIDC serves the fake identity provider until interrupted. The issuer
// is http://ADDR/application/o/wardend/ unless --issuer names another one
// (in CI the provider listens inside a container on every address, and
// the server and the browser reach it as 127.0.0.1).
func fakeOIDC(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("fake-oidc", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:18090", "address to listen on")
	issuer := fs.String("issuer", "", "issuer URL (default http://LISTEN/application/o/wardend/)")
	email := fs.String("email", "", "email of the user the provider logs in (email_verified is true)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" {
		return errors.New("--email is required")
	}
	if *issuer == "" {
		*issuer = "http://" + *listen + "/application/o/wardend/"
	}
	p := fakeoidc.New()
	p.SetIssuer(*issuer)
	p.SetUser(fakeoidc.User{Subject: "e2e-subject", Email: *email, EmailVerified: fakeoidc.True, Name: "E2E User"})
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", *listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() { <-ctx.Done(); _ = srv.Close() }()
	fmt.Fprintln(out, "fake-oidc listening on", *listen)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// ssoBrowser replays what the web vault and a browser do when the CLI opens
// the SSO hub URL: prevalidate, authorize, follow the provider and the
// server callback, then deliver the final redirect to the CLI's localhost
// listener.
func ssoBrowser(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sso-browser", flag.ContinueOnError)
	cacert := fs.String("cacert", "", "PEM file with the CA to trust for the server")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: sso-browser [--cacert FILE] HUB_URL")
	}
	hub, err := url.Parse(fs.Arg(0))
	if err != nil {
		return err
	}
	// The fragment is "/sso?clientId=...&redirectUri=...&state=...&codeChallenge=...".
	_, rawQ, ok := strings.Cut(hub.Fragment, "?")
	if !ok {
		return errors.New("no query in hub fragment")
	}
	q, err := url.ParseQuery(rawQ)
	if err != nil {
		return err
	}
	redirectURI, state, challenge, clientID := q.Get("redirectUri"), q.Get("state"), q.Get("codeChallenge"), q.Get("clientId")
	if redirectURI == "" || state == "" || challenge == "" || clientID == "" {
		return errors.New("hub URL lacks clientId, redirectUri, state or codeChallenge")
	}
	server := hub.Scheme + "://" + hub.Host

	tr := &http.Transport{}
	if *cacert != "" {
		pem, err := os.ReadFile(*cacert)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{
		Transport: tr, Jar: jar, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// The vault calls prevalidate with the domain hint; it must succeed.
	resp, err := get(c, server+"/identity/sso/prevalidate?domainHint=e2e")
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("prevalidate: status %d", resp.StatusCode)
	}

	av := url.Values{
		"client_id": {clientID}, "redirect_uri": {redirectURI}, "response_type": {"code"},
		"scope": {"api offline_access"}, "state": {state + "_identifier=" + ssoOrgIdentifier},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "response_mode": {"query"},
	}
	next := server + "/identity/connect/authorize?" + av.Encode()
	for range 10 {
		resp, err := get(c, next)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if strings.HasPrefix(next, redirectURI) {
			fmt.Fprintln(out, "sso-browser: delivered the callback, status", resp.StatusCode)
			return nil
		}
		loc, err := resp.Location()
		if err != nil {
			return fmt.Errorf("GET %s: status %d without a redirect", strings.SplitN(next, "?", 2)[0], resp.StatusCode)
		}
		next = loc.String()
	}
	return errors.New("too many redirects")
}

func get(c *http.Client, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}
