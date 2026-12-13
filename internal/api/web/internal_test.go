package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
)

func TestCleanName(t *testing.T) {
	cases := map[string]string{
		"/":                       "index.html",
		"/index.html":             "index.html",
		"/app/main.js":            "app/main.js",
		"/.env":                   "",
		"/app/.git/config":        "",
		"/.well-known/x":          "",
		"/../etc/passwd":          "",
		"/a/../b":                 "",
		"/a//b":                   "",
		"//etc/passwd":            "",
		"/a/":                     "",
		"/a\\b":                   "",
		"/a\x00b":                 "",
		"":                        "",
		"relative":                "",
		"/./a":                    "",
		"/app/..hidden":           "",
		"/%2e%2e/x":               "%2e%2e/x", // r.URL.Path is already decoded; a literal "%2e%2e" is just a name
		"/webauthn-connector.htm": "webauthn-connector.htm",
	}
	for in, want := range cases {
		if got := cleanName(in); got != want {
			t.Errorf("cleanName(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzCleanName(f *testing.F) {
	for _, s := range []string{"/", "/a/b", "/../x", "/.x", "/a/./b", "/%2e", "\\"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		n := cleanName(p)
		if n == "" {
			return
		}
		if strings.HasPrefix(n, "/") || strings.Contains(n, "..") && strings.Contains(n, "/..") || strings.HasPrefix(n, ".") ||
			strings.Contains(n, "/.") || strings.ContainsAny(n, "\\\x00") || strings.HasSuffix(n, "/") {
			t.Fatalf("unsafe name %q from %q", n, p)
		}
	})
}

func TestHashedAndContentType(t *testing.T) {
	for n, want := range map[string]bool{
		"app/main.0123456789abcdef.js": true, "123.deadbeefcafe.css": true, "fonts/x-0123abcd.woff2": true,
		"index.html": false, "app/main.js": false, "images/logo.png": false, "a.XYZ.js": false, "a.123.js": false,
	} {
		if hashed.MatchString(n) != want {
			t.Errorf("hashed(%q) != %v", n, want)
		}
	}
	for n, want := range map[string]string{
		"a.wasm": "application/wasm", "a.js": "text/javascript; charset=utf-8", "a.woff2": "font/woff2",
		"a.unknownext": "application/octet-stream", "noext": "application/octet-stream",
	} {
		if got := contentType(n); got != want {
			t.Errorf("contentType(%q) = %q want %q", n, got, want)
		}
	}
}

func TestBuildCSS(t *testing.T) {
	c := config.Default()
	c.SignupsAllowed = false
	c.SendsAllowed = false
	s := buildCSS(c)
	body := string(s.body)
	for _, want := range []string{`a[routerlink="/signup"]`, `bit-nav-item[route="sends"]`, `.vw-sso-login`, "display: none !important"} {
		if !strings.Contains(body, want) {
			t.Errorf("css missing %q", want)
		}
	}
	c.SignupsAllowed, c.SendsAllowed = true, true
	body = string(buildCSS(c).body)
	if strings.Contains(body, "/signup") || strings.Contains(body, `route="sends"`) {
		t.Error("css hides enabled features")
	}
}

// The breach check sends the operator's API key; an answer that redirects
// elsewhere is not followed, so the key reaches only the configured host.
func TestHIBPDoesNotFollowRedirects(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		_, _ = w.Write([]byte("[]"))
	}))
	defer other.Close()
	hibp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.RequestURI(), http.StatusFound)
	}))
	defer hibp.Close()

	h := &handler{hibpKey: "operator-key", hibpURL: hibp.URL + "/", hc: newHIBPClient()}
	req := httptest.NewRequest(http.MethodGet, "/api/hibp/breach?username=a%40example.com", http.NoBody)
	rec := httptest.NewRecorder()
	if err := h.hibp(rec, req); err == nil {
		t.Fatalf("a redirect answer was accepted: %d %s", rec.Code, rec.Body)
	}
	if n := elsewhere.Load(); n != 0 {
		t.Fatalf("the redirect was followed (%d requests to the other host)", n)
	}
}
