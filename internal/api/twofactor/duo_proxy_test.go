package twofactor

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// With HTTPS_PROXY set, Duo requests go through the proxy (which may sit on
// a private address) instead of failing to dial; without it, the dial-time
// address check still refuses non-public destinations.
func TestDuoClientUsesEnvironmentProxy(t *testing.T) {
	if duoHooks != nil {
		t.Skip("Duo test hooks installed")
	}
	var connectHost atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connectHost.Store(r.Host)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer proxy.Close()

	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	resp, err := newDuoClient().Get("https://api-12345678.duosecurity.com/oauth/v1/health_check")
	if err == nil {
		resp.Body.Close()
	}
	if h, _ := connectHost.Load().(string); h != "api-12345678.duosecurity.com:443" {
		t.Fatalf("proxy saw CONNECT %q (err %v); the Duo client did not use HTTPS_PROXY", h, err)
	}

	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	target := httptest.NewTLSServer(http.NotFoundHandler())
	defer target.Close()
	resp, err = newDuoClient().Get(target.URL) // loopback, no proxy: refused at dial time
	if err == nil {
		resp.Body.Close()
	}
	if err == nil || !errors.Is(err, errDuoBlockedAddr) && !strings.Contains(err.Error(), errDuoBlockedAddr.Error()) {
		t.Fatalf("direct loopback dial: %v, want it blocked", err)
	}
}
