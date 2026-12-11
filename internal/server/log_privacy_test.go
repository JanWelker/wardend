package server

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *syncBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestDefaultLogHoldsNoVaultMetadata sends requests that carry sensitive
// values in the path, the query string and the body, and checks that none of
// them reaches the log at the default (info) level. The request log together
// with the client IP must not become a per-user list of the sites in a vault.
func TestDefaultLogHoldsNoVaultMetadata(t *testing.T) {
	cfg, err := config.Load(config.MapLookup(map[string]string{
		"WARDEND_DOMAIN":   "http://localhost:8000",
		"WARDEND_DATA_DIR": t.TempDir(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogLevel != "info" {
		t.Fatalf("default log level %q", cfg.LogLevel)
	}
	var buf syncBuf
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	s, err := New(context.Background(), cfg, Options{Log: log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ts := httptest.NewServer(s.Handler)
	defer ts.Close()

	const (
		domain   = "my-private-bank.invalid"
		accessID = "SendAccessIdMarker"
		sendID   = "11111111-2222-4333-8444-555555555555"
		fileID   = "FileIdMarker"
		token    = "DownloadTokenMarker"
		inviteTk = "InviteTokenMarker"
		email    = "victim-marker@example.com"
	)
	do := func(method, path, ctype, body string) {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	do("GET", "/icons/"+domain+"/icon.png", "", "")
	do("POST", "/api/sends/access/"+accessID, "application/json", "{}")
	do("POST", "/api/sends/access/file/"+fileID, "application/json", "{}")
	do("POST", "/api/sends/"+sendID+"/access/file/"+fileID, "application/json", "{}")
	do("GET", "/api/sends/"+sendID+"/"+fileID+"?t="+token, "", "")
	do("GET", "/attachments/"+sendID+"/"+fileID+"?token="+token, "", "")
	do("POST", "/api/organizations/"+sendID+"/users/"+sendID+"/accept?token="+inviteTk, "application/json", "{}")
	do("POST", "/identity/accounts/prelogin", "application/json", `{"email":"`+email+`"}`)
	do("POST", "/api/accounts/password-hint", "application/json", `{"email":"`+email+`"}`)
	do("POST", "/api/accounts/verify-email-token?email="+url.QueryEscape(email), "application/json", `{"email":"`+email+`"}`)
	do("POST", "/identity/connect/token", "application/x-www-form-urlencoded",
		url.Values{"grant_type": {"password"}, "username": {email}, "password": {"x"}, "scope": {"api offline_access"},
			"client_id": {"web"}, "deviceType": {"9"}, "deviceIdentifier": {sendID}, "deviceName": {"x"}}.Encode())

	out := buf.String()
	if !strings.Contains(out, `"route":"GET /icons/{domain}/icon.png"`) {
		t.Errorf("the request log should name the route pattern: %s", out)
	}
	for _, secret := range []string{domain, accessID, sendID, fileID, token, inviteTk, email, url.QueryEscape(email)} {
		if strings.Contains(out, secret) {
			t.Errorf("default log contains %q: %s", secret, out)
		}
	}
}
