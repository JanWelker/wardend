package web_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeVault builds a vault directory plus a file outside it that must never
// be served.
func fakeVault(t *testing.T) (dir string) {
	t.Helper()
	base := t.TempDir()
	dir = filepath.Join(base, "vault")
	writeFile(t, filepath.Join(base, "outside", "secret.txt"), "TOP-SECRET")
	writeFile(t, filepath.Join(base, "secret-sibling.txt"), "TOP-SECRET")
	writeFile(t, filepath.Join(dir, "index.html"), "<html>vault</html>")
	writeFile(t, filepath.Join(dir, "app", "main.0123456789abcdef.js"), "console.log(1)")
	writeFile(t, filepath.Join(dir, "app", "plain.js"), "console.log(2)")
	writeFile(t, filepath.Join(dir, "wasm", "sdk.wasm"), "\x00asm")
	writeFile(t, filepath.Join(dir, ".hidden"), "TOP-SECRET")
	writeFile(t, filepath.Join(dir, ".git", "config"), "TOP-SECRET")
	writeFile(t, filepath.Join(dir, "duo-connector.html"), "<html>duo</html>")
	writeFile(t, filepath.Join(dir, "real", "inside.txt"), "inside")
	if err := os.Symlink(filepath.Join(base, "outside", "secret.txt"), filepath.Join(dir, "leak.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(filepath.Join(base, "outside"), filepath.Join(dir, "leakdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../secret-sibling.txt", filepath.Join(dir, "rel-leak.txt")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func newServer(t *testing.T, mut func(*config.Config)) *testutil.Server {
	t.Helper()
	return testutil.NewServer(t, func(c *config.Config) {
		if mut != nil {
			mut(c)
		}
	})
}

// rawGet sends target exactly as written (no client-side path cleaning).
func rawGet(t *testing.T, srv *testutil.Server, method, target string) (status int, hdr http.Header, body string) {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", method, target, u.Host)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("%s: %v", target, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func TestStaticServing(t *testing.T) {
	dir := fakeVault(t)
	srv := newServer(t, func(c *config.Config) { c.WebVaultEnabled, c.WebVaultDir = true, dir })

	st, h, body := rawGet(t, srv, "GET", "/")
	if st != 200 || body != "<html>vault</html>" || h.Get("Cache-Control") != "no-cache" || !strings.HasPrefix(h.Get("Content-Type"), "text/html") {
		t.Fatalf("index: %d %q %v", st, body, h)
	}
	if h.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(h.Get("Content-Security-Policy"), "wasm-unsafe-eval") {
		t.Fatalf("security headers missing: %v", h)
	}
	st, h, _ = rawGet(t, srv, "GET", "/app/main.0123456789abcdef.js")
	if st != 200 || h.Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("hashed asset: %d %v", st, h)
	}
	st, h, _ = rawGet(t, srv, "GET", "/app/plain.js")
	if st != 200 || strings.Contains(h.Get("Cache-Control"), "immutable") {
		t.Fatalf("plain asset: %d %v", st, h)
	}
	st, h, _ = rawGet(t, srv, "GET", "/wasm/sdk.wasm")
	if st != 200 || h.Get("Content-Type") != "application/wasm" {
		t.Fatalf("wasm: %d %v", st, h)
	}
	st, _, _ = rawGet(t, srv, "HEAD", "/")
	if st != 200 {
		t.Fatalf("HEAD /: %d", st)
	}
	// connector pages get their own policy (see connector_test.go)
	st, h, _ = rawGet(t, srv, "GET", "/duo-connector.html")
	if st != 200 || !strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("connector: %d %v", st, h)
	}
	// HTML documents get their own browsing context group; other files do not
	for p, want := range map[string]string{"/": "same-origin", "/index.html": "same-origin", "/duo-connector.html": "same-origin", "/app/plain.js": ""} {
		if _, h, _ := rawGet(t, srv, "GET", p); h.Get("Cross-Origin-Opener-Policy") != want {
			t.Errorf("%s: Cross-Origin-Opener-Policy = %q, want %q", p, h.Get("Cross-Origin-Opener-Policy"), want)
		}
	}
	// conditional request
	st, _, _ = rawGet(t, srv, "GET", "/app/plain.js")
	if st != 200 {
		t.Fatal(st)
	}
}

func TestStaticRefusals(t *testing.T) {
	dir := fakeVault(t)
	srv := newServer(t, func(c *config.Config) { c.WebVaultEnabled, c.WebVaultDir = true, dir })
	targets := []string{
		"/../outside/secret.txt", "/../../secret-sibling.txt", "/%2e%2e/%2e%2e/secret-sibling.txt", "/%2e%2e%2fsecret-sibling.txt",
		"/..%2fsecret-sibling.txt", "/app/..%2f..%2fsecret-sibling.txt", "/app/%2e%2e/%2e%2e/secret-sibling.txt",
		"/..%5csecret-sibling.txt", "/%252e%252e/secret-sibling.txt", "//etc/passwd", "/etc/passwd", "/%00", "/index.html%00.png",
		"/leak.txt", "/leakdir/secret.txt", "/rel-leak.txt", // symlinks pointing outside
		"/.hidden", "/.git/config", "/app/.hidden", "/%2ehidden", "/%2egit/config",
		"/app/", "/real", "/real/", "/app", // directories
		"/nonexistent.js", "/some/spa/route", // no SPA fallback
		"/api/nonexistent", "/identity/nope",
	}
	for _, tg := range targets {
		st, _, body := rawGet(t, srv, "GET", tg)
		if strings.Contains(body, "TOP-SECRET") {
			t.Errorf("%s leaked secret (status %d)", tg, st)
		}
		if st == 200 {
			t.Errorf("%s: unexpected 200", tg)
		}
	}
	for _, tg := range []string{"/nonexistent.js", "/some/spa/route", "/leak.txt", "/.hidden"} {
		if st, _, _ := rawGet(t, srv, "GET", tg); st != 404 {
			t.Errorf("%s: status %d, want 404", tg, st)
		}
	}
	if st, _, _ := rawGet(t, srv, "POST", "/index.html"); st == 200 {
		t.Error("POST served a file")
	}
}

func TestIndexHTMLRedirect(t *testing.T) {
	srv := newServer(t, func(c *config.Config) { c.WebVaultDir = fakeVault(t) })
	st, h, _ := rawGet(t, srv, "GET", "/index.html")
	if st != 301 || h.Get("Location") != "/" {
		t.Fatalf("%d %v", st, h)
	}
}

func TestWebVaultDisabledAndMissingDir(t *testing.T) {
	for name, mut := range map[string]func(*config.Config){
		"disabled": func(c *config.Config) { c.WebVaultEnabled, c.WebVaultDir = false, fakeVault(t) },
		"no dir":   func(c *config.Config) { c.WebVaultEnabled, c.WebVaultDir = true, filepath.Join(t.TempDir(), "missing") },
	} {
		srv := newServer(t, mut)
		for _, p := range []string{"/", "/index.html", "/app/main.0123456789abcdef.js", "/css/vaultwarden.css", "/app-id.json"} {
			if st, _, body := rawGet(t, srv, "GET", p); st != 404 || strings.Contains(body, "vault") {
				t.Errorf("%s %s: %d %q", name, p, st, body)
			}
		}
		// API stays up
		if st, _, _ := rawGet(t, srv, "GET", "/alive"); st != 200 {
			t.Errorf("%s: /alive %d", name, st)
		}
	}
}

func TestStaticMetaEndpoints(t *testing.T) {
	srv := newServer(t, func(c *config.Config) { c.WebVaultDir = fakeVault(t); c.SignupsAllowed = false })
	st, h, body := rawGet(t, srv, "GET", "/css/vaultwarden.css")
	if st != 200 || !strings.HasPrefix(h.Get("Content-Type"), "text/css") || !strings.Contains(body, "/signup") {
		t.Fatalf("css: %d %v %q", st, h, body)
	}
	st, h, body = rawGet(t, srv, "GET", "/app-id.json")
	if st != 200 || h.Get("Content-Type") != "application/fido.trusted-apps+json" || !strings.Contains(body, srv.Config.DomainOrigin) {
		t.Fatalf("app-id: %d %v %q", st, h, body)
	}
	if st, _, body = rawGet(t, srv, "GET", "/.well-known/apple-app-site-association"); st != 200 || !strings.Contains(body, "webcredentials") {
		t.Fatalf("aasa: %d", st)
	}
}

func getJSON(t *testing.T, srv *testutil.Server, path string, out any) int {
	t.Helper()
	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("%s: %v (%s)", path, err, b)
		}
	}
	return resp.StatusCode
}

func TestHealthEndpoints(t *testing.T) {
	srv := newServer(t, nil)
	for _, p := range []string{"/alive", "/api/alive", "/api/now"} {
		var s string
		if st := getJSON(t, srv, p, &s); st != 200 {
			t.Fatalf("%s: %d", p, st)
		}
		if _, err := time.Parse("2006-01-02T15:04:05.000000Z", s); err != nil {
			t.Errorf("%s: bad timestamp %q", p, s)
		}
	}
	var v string
	if st := getJSON(t, srv, "/api/version", &v); st != 200 || v == "" {
		t.Fatalf("version %d %q", st, v)
	}
	for _, p := range []string{"/livez", "/readyz"} {
		if st, _, body := rawGet(t, srv, "GET", p); st != 200 || body != "" {
			t.Fatalf("%s: %d %q", p, st, body)
		}
	}
	// the DB is really pinged: closing it makes /alive fail with a generic body
	srv.App.Close()
	st, _, body := rawGet(t, srv, "GET", "/alive")
	if st != 503 || strings.Contains(strings.ToLower(body), "sql") {
		t.Fatalf("alive after db close: %d %q", st, body)
	}
	// Liveness does not depend on the database: an outage must not make the
	// orchestrator restart a process that serves HTTP fine.
	if st, _, body := rawGet(t, srv, "GET", "/livez"); st != 200 || body != "" {
		t.Fatalf("livez after db close: %d %q", st, body)
	}
	// Readiness shares one answer per second, then sees the outage.
	if st, _, _ := rawGet(t, srv, "GET", "/readyz"); st != 200 {
		t.Fatalf("readyz within the cached second: %d", st)
	}
	srv.Clock.Advance(time.Second)
	st, _, body = rawGet(t, srv, "GET", "/readyz")
	if st != 503 || strings.Contains(strings.ToLower(body), "sql") || strings.Contains(body, "database") {
		t.Fatalf("readyz after db close: %d %q", st, body)
	}
}

func TestConfigShape(t *testing.T) {
	srv := newServer(t, func(c *config.Config) {
		c.Version, c.Commit = "1.2.3", "abc123"
		c.SignupsAllowed = false
		c.Domain = "http://localhost:8000/"
	})
	var cfg map[string]any
	if st := getJSON(t, srv, "/api/config", &cfg); st != 200 {
		t.Fatalf("status %d", st)
	}
	if cfg["object"] != "config" || cfg["version"] != "2026.6.0" || cfg["gitHash"] != "abc123" {
		t.Fatalf("top level: %v", cfg)
	}
	env := cfg["environment"].(map[string]any)
	for k, want := range map[string]string{"vault": "http://localhost:8000", "api": "http://localhost:8000/api",
		"identity": "http://localhost:8000/identity", "notifications": "http://localhost:8000/notifications"} {
		if env[k] != want {
			t.Errorf("environment.%s = %v want %s", k, env[k], want)
		}
	}
	if cfg["settings"].(map[string]any)["disableUserRegistration"] != true {
		t.Error("disableUserRegistration should be true")
	}
	if cfg["push"].(map[string]any)["pushTechnology"] != float64(0) {
		t.Error("push")
	}
	if _, ok := cfg["featureStates"].(map[string]any); !ok {
		t.Error("featureStates missing")
	}
	// signups allowed -> false
	srv2 := newServer(t, nil)
	var c2 map[string]any
	getJSON(t, srv2, "/api/config", &c2)
	if c2["settings"].(map[string]any)["disableUserRegistration"] != false {
		t.Error("disableUserRegistration should be false")
	}
	var v string
	getJSON(t, srv, "/api/version", &v)
	if v != "1.2.3" {
		t.Errorf("version %q", v)
	}
}

func TestFeatureFlagsConfig(t *testing.T) {
	srv := newServer(t, func(c *config.Config) {
		base := c.Lookup
		c.Lookup = func(k string) (string, bool) {
			if k == "WARDEND_CLIENT_FEATURE_FLAGS" {
				return "ssh-agent, Mutual-TLS", true
			}
			return base(k)
		}
	})
	var cfg map[string]any
	getJSON(t, srv, "/api/config", &cfg)
	fs := cfg["featureStates"].(map[string]any)
	if fs["ssh-agent"] != true || fs["mutual-tls"] != true || fs["pm-19148-innovation-archive"] != true {
		t.Fatalf("%v", fs)
	}
}

func TestHIBP(t *testing.T) {
	srv := newServer(t, nil)
	if st := getJSON(t, srv, "/api/hibp/breach?username=a@example.com", nil); st != 401 {
		t.Fatalf("unauthenticated: %d", st)
	}
	alice := srv.NewUser("alice@example.com")
	var out []map[string]any
	if st := alice.GetJSON("/api/hibp/breach?username=a%40example.com", &out); st != 200 || len(out) != 1 {
		t.Fatalf("status %d %v", st, out)
	}
	if !strings.Contains(out[0]["description"].(string), "a%40example.com") {
		t.Error("username not escaped into description")
	}
	if st := alice.GetJSON("/api/hibp/breach", nil); st != 400 {
		t.Fatalf("missing username: %d", st)
	}
}

func TestUnknownAPIPathIsJSON404(t *testing.T) {
	srv := newServer(t, nil)
	for _, m := range []string{"GET", "POST"} {
		st, h, body := rawGet(t, srv, m, "/api/does-not-exist")
		if st != 404 || !strings.Contains(h.Get("Content-Type"), "json") || !strings.Contains(body, "message") && !strings.Contains(body, "Message") {
			t.Errorf("%s: %d %v %q", m, st, h, body)
		}
	}
}
