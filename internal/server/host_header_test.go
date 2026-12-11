package server_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/clock"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/server"
	"github.com/JanWelker/wardend/internal/testutil"
)

// Every URL the server builds comes from WARDEND_DOMAIN. A request that lies
// about its Host, X-Forwarded-Host, X-Forwarded-Proto or Forwarded header
// (the classic password-reset poisoning) must change none of them: not a link
// in a mail, not an attachment or Send download link, and not the relying
// party id or origin of a WebAuthn or passkey ceremony.

const evilHost = "evil.example"

// spoofed sends a request whose Host and forwarding headers claim to be
// evilHost over plain http. The Authorization header is c's token, if any.
func spoofed(t *testing.T, srv *testutil.Server, token, method, path string, body any) (status int, out []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(context.Background(), method, srv.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = evilHost
	req.Header.Set("X-Forwarded-Host", evilHost)
	req.Header.Set("X-Forwarded-Proto", "http")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.Header.Set("X-Original-Host", evilHost)
	req.Header.Set("Forwarded", "host="+evilHost+";proto=http")
	req.Header.Set("Origin", "http://"+evilHost)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, b
}

func TestSpoofedHostDoesNotChangeDownloadLinks(t *testing.T) {
	srv := testutil.NewServer(t)
	domain := srv.Config.Domain
	alice := srv.NewUser("alice@example.com")

	// Attachment download link.
	var cipher map[string]any
	alice.MustPostJSON("/api/ciphers", map[string]any{
		"type": 2, "name": testutil.EncSym, "notes": nil, "secureNote": map[string]any{"type": 0},
	}, &cipher)
	cid := cipher["id"].(string)
	attID := alice.UploadAttachment(cid, alice.UserKey, "a.txt", []byte(alice.UserKey.EncryptString("data")))
	st, b := spoofed(t, srv, alice.AccessToken, "GET", "/api/ciphers/"+cid+"/attachment/"+attID, nil)
	var att struct{ URL string }
	if st != http.StatusOK || json.Unmarshal(b, &att) != nil || !strings.HasPrefix(att.URL, domain+"/attachments/") {
		t.Fatalf("attachment link under a spoofed host: %d %s (domain %s)", st, b, domain)
	}
	// The sync response and the cipher object carry attachment links too.
	for _, p := range []string{"/api/sync", "/api/ciphers/" + cid} {
		if st, b := spoofed(t, srv, alice.AccessToken, "GET", p, nil); st != http.StatusOK || strings.Contains(string(b), evilHost) {
			t.Fatalf("%s under a spoofed host: %d, mentions %s: %v", p, st, evilHost, strings.Contains(string(b), evilHost))
		}
	}

	// Send file download link.
	var created struct {
		SendResponse struct {
			ID       string
			AccessID string `json:"accessId"`
			File     struct{ ID string }
		}
		URL string
	}
	k := testutil.NewSymmetricKey()
	alice.MustPostJSON("/api/sends/file/v2", map[string]any{
		"type": 1, "key": alice.UserKey.Encrypt(k.Bytes()), "name": k.EncryptString("file"), "fileLength": 10,
		"file":         map[string]any{"fileName": k.EncryptString("a.txt")},
		"deletionDate": srv.Clock.Now().Add(24 * time.Hour).Format(time.RFC3339), "disabled": false,
	}, &created)
	if st := alice.Multipart("/api"+created.URL, nil, "data", "file", []byte("0123456789")); st/100 != 2 {
		t.Fatalf("upload send file: %d", st)
	}
	st, b = spoofed(t, srv, "", "POST", "/api/sends/"+created.SendResponse.AccessID+"/access/file/"+created.SendResponse.File.ID, map[string]any{})
	var dl struct{ URL string }
	if st != http.StatusOK || json.Unmarshal(b, &dl) != nil || !strings.HasPrefix(dl.URL, domain+"/api/sends/") {
		t.Fatalf("send file link under a spoofed host: %d %s (domain %s)", st, b, domain)
	}
}

func TestSpoofedHostDoesNotChangeWebAuthnCeremonies(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	u, err := url.Parse(srv.Config.Domain)
	if err != nil {
		t.Fatal(err)
	}
	pw := map[string]any{"masterPasswordHash": alice.PasswordHash()}

	var opt struct {
		Options struct {
			RP struct{ ID string } `json:"rp"`
		}
	}
	st, b := spoofed(t, srv, alice.AccessToken, "POST", "/api/webauthn/attestation-options", pw)
	if st != http.StatusOK || json.Unmarshal(b, &opt) != nil || opt.Options.RP.ID != u.Hostname() {
		t.Fatalf("passkey attestation options under a spoofed host: %d %s, want rp id %s", st, b, u.Hostname())
	}
	st, b = spoofed(t, srv, "", "GET", "/identity/accounts/webauthn/assertion-options", nil)
	if st != http.StatusOK || strings.Contains(string(b), evilHost) || !strings.Contains(string(b), `"rpId":"`+u.Hostname()+`"`) {
		t.Fatalf("passkey assertion options under a spoofed host: %d %s", st, b)
	}
	var vt struct{ UserVerificationToken string }
	alice.MustPostJSON("/api/two-factor/get-webauthn", pw, &vt)
	st, b = spoofed(t, srv, alice.AccessToken, "POST", "/api/two-factor/get-webauthn-challenge", map[string]any{"userVerificationToken": vt.UserVerificationToken})
	if st != http.StatusOK || strings.Contains(string(b), evilHost) || !strings.Contains(string(b), u.Hostname()) {
		t.Fatalf("webauthn 2fa challenge under a spoofed host: %d %s", st, b)
	}
}

// smtpSink is a plain in-process SMTP server that keeps the bodies it gets.
type smtpSink struct {
	ln   net.Listener
	mu   sync.Mutex
	msgs []string
}

func newSMTPSink(t *testing.T) *smtpSink {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &smtpSink{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
	return s
}

func (s *smtpSink) handle(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	w := func(l string) { _, _ = c.Write([]byte(l + "\r\n")) }
	w("220 sink ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			w("250 sink")
		case strings.HasPrefix(cmd, "DATA"):
			w("354 go ahead")
			var sb strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				sb.WriteString(l)
			}
			s.mu.Lock()
			s.msgs = append(s.msgs, sb.String())
			s.mu.Unlock()
			w("250 queued")
		case strings.HasPrefix(cmd, "QUIT"):
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

// mails returns the decoded bodies received so far.
func (s *smtpSink) mails() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.msgs))
	for _, m := range s.msgs {
		_, body, _ := strings.Cut(m, "\r\n\r\n")
		dec, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
		out = append(out, m[:len(m)-len(body)]+string(dec))
	}
	return out
}

func (s *smtpSink) waitFor(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if m := s.mails(); len(m) >= n {
			return m
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected %d mails, got %d", n, len(s.mails()))
	return nil
}

func TestSpoofedHostDoesNotChangeMailLinks(t *testing.T) {
	sink := newSMTPSink(t)
	host, port, _ := net.SplitHostPort(sink.ln.Addr().String())
	cfg, err := config.Load(config.MapLookup(map[string]string{
		"WARDEND_DOMAIN":          "https://vault.example.com",
		"WARDEND_DATA_DIR":        t.TempDir(),
		"WARDEND_SIGNUPS_ALLOWED": "true",
		"WARDEND_SIGNUPS_VERIFY":  "true",
		"WARDEND_SMTP_HOST":       host,
		"WARDEND_SMTP_PORT":       port,
		"WARDEND_SMTP_SECURITY":   "off",
		"WARDEND_SMTP_FROM":       "noreply@example.com",
	}))
	if err != nil {
		t.Fatal(err)
	}
	cfg.PasswordIterations, cfg.ClientKDFIter = testutil.PasswordIterations, testutil.ClientKDFIter
	s, err := server.New(context.Background(), cfg, server.Options{Clock: clock.NewFake(testutil.Epoch)})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s.Handler)
	t.Cleanup(func() { hs.Close(); s.Close() })
	srv := &testutil.Server{Server: hs, T: t, Deps: s.Deps, Config: cfg}

	// A registration link mailed on a spoofed request, then the account it
	// leads to, then a delete-account link.
	c := srv.NewClient("alice@example.com")
	if st, b := spoofed(t, srv, "", "POST", "/identity/accounts/register/send-verification-email",
		map[string]any{"email": c.Email, "name": "Alice", "receiveMarketingEmails": false}); st/100 != 2 {
		t.Fatalf("send-verification-email: %d %s", st, b)
	}
	mails := sink.waitFor(t, 1)
	m := regexp.MustCompile(`token=([A-Za-z0-9._~%-]+)`).FindStringSubmatch(mails[0])
	if m == nil {
		t.Fatalf("no token link in the verification mail:\n%s", mails[0])
	}
	tok, _ := url.QueryUnescape(m[1])
	if st := c.PostJSON("/identity/accounts/register/finish", c.RegisterBody(tok), nil); st != http.StatusOK {
		t.Fatalf("register/finish: %d", st)
	}
	if st, b := spoofed(t, srv, "", "POST", "/api/accounts/delete-recover", map[string]any{"email": c.Email}); st/100 != 2 {
		t.Fatalf("delete-recover: %d %s", st, b)
	}
	mails = sink.waitFor(t, 3) // verification, welcome, delete link
	links := 0
	for _, mail := range mails {
		if strings.Contains(mail, evilHost) {
			t.Fatalf("a mail mentions the spoofed host:\n%s", mail)
		}
		for _, l := range regexp.MustCompile(`https?://[^\s"'<>]+`).FindAllString(mail, -1) {
			links++
			if !strings.HasPrefix(l, "https://vault.example.com") {
				t.Fatalf("link %q does not start with the configured domain", l)
			}
		}
	}
	if links == 0 {
		t.Fatal("no links found in the mails")
	}
}
