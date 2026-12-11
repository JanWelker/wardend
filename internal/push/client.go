package push

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// maxResponse caps every response body read from the relay or identity
// server; none of them legitimately sends more than a few hundred bytes.
const maxResponse = 64 << 10

// statusError is a non-2xx answer. Only 5xx is worth retrying.
type statusError struct {
	op     string
	status int
}

func (e *statusError) Error() string { return fmt.Sprintf("%s: unexpected status %d", e.op, e.status) }

// permanentError marks failures a retry cannot fix (bad token response).
type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// retryable reports whether the failed delivery may be tried again: network
// errors and 5xx answers. Client errors and malformed answers are final.
func retryable(err error) bool {
	var se *statusError
	if errors.As(err, &se) {
		return se.status >= 500
	}
	var pe *permanentError
	return !errors.As(err, &pe)
}

// inner strips the *url.Error wrapper (method and URL) from a transport error.
func inner(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// client talks to the identity server and the relay. The only hosts it ever
// contacts are the two configured URIs; redirects are never followed, so the
// bearer token cannot be sent anywhere else.
type client struct {
	hc          *http.Client
	relay       string
	identity    string
	clientID    string
	secret      string
	timeout     time.Duration
	now         func() time.Time
	tokenMargin time.Duration

	mu    sync.Mutex // held while fetching: one refresh at a time
	token string
	until time.Time
}

func newClient(s Settings, now func() time.Time) *client {
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        10,
		IdleConnTimeout:     60 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	// Certificate verification stays at the Go default (on, system roots).
	return &client{
		hc: &http.Client{
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		relay: s.RelayURI, identity: s.IdentityURI,
		clientID: "installation." + s.InstallationID, secret: s.InstallationKey,
		timeout: s.RequestTimeout, now: now, tokenMargin: time.Minute,
	}
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int64  `json:"expires_in"`
}

// accessToken returns a cached relay token or fetches a new one
// (client-credentials grant, scope api.push). Concurrent callers wait for
// one fetch instead of each starting their own.
func (c *client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.now().Before(c.until) {
		return c.token, nil
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"scope":         {"api.push"},
		"client_id":     {c.clientID},
		"client_secret": {c.secret},
	}
	rctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, c.identity+"/connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", &permanentError{err}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("push token request: %w", inner(err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if resp.StatusCode/100 != 2 {
		return "", &statusError{op: "push token request", status: resp.StatusCode}
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" || len(tr.AccessToken) > 8192 ||
		strings.ContainsAny(tr.AccessToken, "\r\n\x00 ") || tr.ExpiresIn <= 0 {
		return "", &permanentError{errors.New("push token request: malformed token response")}
	}
	life := time.Duration(min(tr.ExpiresIn, 86400)) * time.Second
	// Refresh shortly before expiry; a very short lifetime is used up to
	// half so the token is not refetched for every request.
	margin := min(c.tokenMargin, life/2)
	c.token, c.until = tr.AccessToken, c.now().Add(life-margin)
	return c.token, nil
}

// invalidate forgets tok (the relay said 401) unless a newer one is cached.
func (c *client) invalidate(tok string) {
	c.mu.Lock()
	if c.token == tok {
		c.token, c.until = "", time.Time{}
	}
	c.mu.Unlock()
}

// post sends one JSON body to a relay path. A 401 drops the cached token and
// repeats the request once with a fresh one.
func (c *client) post(ctx context.Context, path string, body []byte) error {
	for attempt := 0; ; attempt++ {
		tok, err := c.accessToken(ctx)
		if err != nil {
			return err
		}
		err = c.postWith(ctx, tok, path, body)
		var se *statusError
		if attempt == 0 && errors.As(err, &se) && se.status == http.StatusUnauthorized {
			c.invalidate(tok)
			continue
		}
		return err
	}
}

func (c *client) postWith(ctx context.Context, tok, path string, body []byte) error {
	rctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, c.relay+path, bytes.NewReader(body))
	if err != nil {
		return &permanentError{err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("push relay %s: %w", path, inner(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponse))
	if resp.StatusCode/100 != 2 {
		return &statusError{op: "push relay " + path, status: resp.StatusCode}
	}
	return nil
}
