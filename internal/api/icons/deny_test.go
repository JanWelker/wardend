package icons_test

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
)

// WARDEND_ICON_DENY_REGEX holds for every host the server contacts, not only
// the domain in the request path: a page that links its icon to a denied
// host, and a redirect to one, must not make the server connect there.
func TestDenyRegexAppliesToIconLinksAndRedirects(t *testing.T) {
	var mu sync.Mutex
	var deniedHits, okHits []string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if strings.Contains(host, "blocked.example.com") {
			mu.Lock()
			deniedHits = append(deniedHits, host+r.URL.Path)
			mu.Unlock()
			w.Write(pngBytes)
			return
		}
		switch {
		case strings.HasPrefix(host, "link.example.com") && r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<html><head><link rel="icon" href="http://x.blocked.example.com/secret.png"></head></html>`)
		case strings.HasPrefix(host, "redir.example.com"):
			http.Redirect(w, r, "http://y.blocked.example.com"+r.URL.Path, http.StatusFound)
		case strings.HasPrefix(host, "chain.example.com"):
			// An allowed hop first, the denied host only at the end.
			http.Redirect(w, r, "http://hop.example.com"+r.URL.Path, http.StatusFound)
		case strings.HasPrefix(host, "hop.example.com"):
			http.Redirect(w, r, "http://z.blocked.example.com"+r.URL.Path, http.StatusFound)
		case strings.HasPrefix(host, "good.example.com") && r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<html><head><link rel="icon" href="http://cdn.example.com/icon.png"></head></html>`)
		case strings.HasPrefix(host, "cdn.example.com"):
			mu.Lock()
			okHits = append(okHits, host+r.URL.Path)
			mu.Unlock()
			w.Write(pngBytes)
		default:
			http.NotFound(w, r)
		}
	})
	fakeNet(t, mux)
	srv := newIconServer(t, func(c *config.Config) {
		lookupWith(c, map[string]string{"WARDEND_ICON_DENY_REGEX": `\.blocked\.example\.com$`})
	})

	if resp, _ := get(t, srv, "/icons/x.blocked.example.com/icon.png"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("direct request of a denied domain: %d", resp.StatusCode)
	}
	for _, domain := range []string{"link.example.com", "redir.example.com", "chain.example.com"} {
		get(t, srv, "/icons/"+domain+"/icon.png")
	}
	mu.Lock()
	if len(deniedHits) > 0 {
		t.Errorf("the server contacted denied hosts: %v", deniedHits)
	}
	mu.Unlock()

	// Hosts that do not match are unaffected, including discovered ones.
	if resp, body := get(t, srv, "/icons/good.example.com/icon.png"); resp.StatusCode != http.StatusOK || len(body) != len(pngBytes) {
		t.Fatalf("allowed domain with an allowed icon host: %d", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(okHits) == 0 {
		t.Error("the allowed icon host was never contacted")
	}
}
