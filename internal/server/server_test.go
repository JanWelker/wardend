package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
)

func newTestServer(t *testing.T, domain string) *Server {
	t.Helper()
	cfg, err := config.Load(config.MapLookup(map[string]string{
		"WARDEND_DOMAIN":   domain,
		"WARDEND_DATA_DIR": t.TempDir(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(context.Background(), cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestWiringAndDomainPath(t *testing.T) {
	s := newTestServer(t, "http://localhost:8000/vault/")
	ts := httptest.NewServer(s.Handler)
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/vault/identity/accounts/prelogin", "application/json", strings.NewReader(`{"email":"a@b.c"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("prefixed route: %d", resp.StatusCode)
	}
	resp, _ = http.Post(ts.URL+"/identity/accounts/prelogin", "application/json", strings.NewReader(`{"email":"a@b.c"}`))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unprefixed route: %d", resp.StatusCode)
	}
	if s.HTTPServer().ReadHeaderTimeout == 0 || s.HTTPServer().MaxHeaderBytes == 0 {
		t.Fatal("server timeouts not set")
	}
}

func TestUnauthenticatedAPIRejected(t *testing.T) {
	s := newTestServer(t, "http://localhost:8000")
	ts := httptest.NewServer(s.Handler)
	defer ts.Close()
	for _, p := range []string{"/api/accounts/profile", "/api/devices", "/api/accounts/keys"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+p, http.NoBody)
		req.Header.Set("Authorization", "Bearer garbage")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
}

func TestCORSPreflight(t *testing.T) {
	s := newTestServer(t, "http://localhost:8000")
	ts := httptest.NewServer(s.Handler)
	defer ts.Close()
	req, _ := http.NewRequest(http.MethodOptions, ts.URL+"/api/accounts/profile", http.NoBody)
	req.Header.Set("Origin", "http://localhost:8000")
	req.Header.Set("Access-Control-Request-Method", "GET")
	req.Header.Set("Access-Control-Request-Headers", "authorization,content-type")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Access-Control-Allow-Origin") != "http://localhost:8000" {
		t.Fatalf("preflight: %d %v", resp.StatusCode, resp.Header)
	}
	req.Header.Set("Origin", "https://evil.example")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("foreign origin allowed")
	}
}

// In icon redirect mode the web vault loads icons from the external
// service, so its origin must be in img-src.
func TestIconRedirectCSP(t *testing.T) {
	for _, tc := range []struct{ redirect, want, notWant string }{
		{"", "img-src 'self' data: https://haveibeenpwned.com;", "gstatic"},
		{"google", "https://www.google.com https://*.gstatic.com", ""},
		{"https://icons.example.net/{}.png", "https://icons.example.net", ""},
	} {
		env := map[string]string{"WARDEND_DOMAIN": "http://localhost:8000", "WARDEND_DATA_DIR": t.TempDir()}
		if tc.redirect != "" {
			env["WARDEND_ICON_REDIRECT_URL"] = tc.redirect
		}
		cfg, err := config.Load(config.MapLookup(env))
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(context.Background(), cfg, Options{})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		s.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/config", http.NoBody))
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, tc.want) || (tc.notWant != "" && strings.Contains(csp, tc.notWant)) {
			t.Errorf("redirect %q: CSP %q", tc.redirect, csp)
		}
		s.Close()
	}
}

// Shutdown stops jobs and services, drains the mailer and closes the
// database, in that order, each step bounded on its own.
func TestShutdown(t *testing.T) {
	cfg, err := config.Load(config.MapLookup(map[string]string{
		"WARDEND_DOMAIN": "http://localhost:8000", "WARDEND_DATA_DIR": t.TempDir(),
		"WARDEND_SMTP_HOST": "smtp.invalid", "WARDEND_SMTP_FROM": "w@example.com",
	}))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(context.Background(), cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Deps.Mailer.(interface{ Close(context.Context) error }); !ok {
		t.Fatalf("SMTP mailer not installed: %T", s.Deps.Mailer)
	}
	s.StartJobs()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.Shutdown(DefaultShutdownTimeouts); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if err := s.Deps.Store.DB().PingContext(ctx); err == nil {
		t.Fatal("database still open after shutdown")
	}
	if err := s.Deps.Mailer.SendWelcome(ctx, "a@example.com"); err == nil {
		t.Fatal("mailer accepts mail after shutdown")
	}
}

// closingMailer records the context its Close was called with.
type closingMailer struct {
	app.RecordingMailer
	ctxErr chan error
}

func (m *closingMailer) Close(ctx context.Context) error {
	m.ctxErr <- ctx.Err()
	return nil
}

// A job that outlives its budget neither takes the mail drain's time (the
// mailer gets a live context) nor sees the database closed under it.
func TestShutdownJobsOverrunKeepsDatabase(t *testing.T) {
	cfg, err := config.Load(config.MapLookup(map[string]string{
		"WARDEND_DOMAIN": "http://localhost:8000", "WARDEND_DATA_DIR": t.TempDir(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	m := &closingMailer{ctxErr: make(chan error, 1)}
	s, err := New(context.Background(), cfg, Options{Mailer: m})
	if err != nil {
		t.Fatal(err)
	}
	release, started := make(chan struct{}), make(chan struct{})
	s.Deps.Jobs.Service("slow-writer", func(context.Context) {
		close(started)
		<-release // ignores cancellation, like a job stuck in a long write
	})
	s.StartJobs()
	<-started
	err = s.Shutdown(ShutdownTimeouts{Jobs: time.Millisecond, Mail: time.Hour, DB: time.Hour})
	if err == nil || !strings.Contains(err.Error(), "database left open") {
		t.Fatalf("shutdown error %v, want the jobs overrun reported", err)
	}
	if ce := <-m.ctxErr; ce != nil {
		t.Fatalf("mail drain got an expired context: %v", ce)
	}
	if err := s.Deps.Store.DB().PingContext(context.Background()); err != nil {
		t.Fatalf("database closed under a running job: %v", err)
	}
	close(release)
	<-s.jobsDone
	s.Close()
}

// DrainHTTP closes connections still busy after the HTTP budget, so the
// steps after it start on time.
func TestDrainHTTPClosesAfterBudget(t *testing.T) {
	inHandler, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(inHandler)
		<-release
	})}
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = hs
	ts.Start()
	go func() {
		resp, err := http.Get(ts.URL)
		if err == nil {
			resp.Body.Close()
		}
	}()
	<-inHandler
	if err := DrainHTTP(hs, time.Millisecond); err == nil {
		t.Fatal("drain reported success with a request still running")
	}
	if err := DrainHTTP(&http.Server{}, time.Second); err != nil {
		t.Fatalf("idle server: %v", err)
	}
}

// An injected mailer (tests) is kept even with SMTP configured, so tests
// run with mail enabled and still read the mails.
func TestInjectedMailerKept(t *testing.T) {
	cfg, err := config.Load(config.MapLookup(map[string]string{
		"WARDEND_DOMAIN": "http://localhost:8000", "WARDEND_DATA_DIR": t.TempDir(),
		"WARDEND_SMTP_HOST": "smtp.invalid", "WARDEND_SMTP_FROM": "w@example.com",
	}))
	if err != nil {
		t.Fatal(err)
	}
	m := &app.RecordingMailer{}
	s, err := New(context.Background(), cfg, Options{Mailer: m})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Deps.Mailer != app.Mailer(m) || !cfg.MailEnabled() {
		t.Fatalf("mailer replaced: %T", s.Deps.Mailer)
	}
	// Invalid mail module settings still fail startup.
	cfg2, err := config.Load(config.MapLookup(map[string]string{
		"WARDEND_DOMAIN": "http://localhost:8000", "WARDEND_DATA_DIR": t.TempDir(),
		"WARDEND_SMTP_HOST": "smtp.invalid", "WARDEND_SMTP_FROM": "w@example.com", "WARDEND_SMTP_WORKERS": "1000",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if s2, err := New(context.Background(), cfg2, Options{Mailer: m}); err == nil {
		s2.Close()
		t.Error("invalid SMTP settings accepted with an injected mailer")
	}
}
