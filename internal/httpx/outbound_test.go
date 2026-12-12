package httpx

import (
	"net/http"
	"testing"

	"golang.org/x/net/http/httpproxy"
)

func TestProxyRule(t *testing.T) {
	p := newProxy(&httpproxy.Config{HTTPSProxy: "proxy.internal:3128", HTTPProxy: "http://10.0.0.5", NoProxy: "yubico.example"})
	for _, tc := range []struct {
		url, want string
	}{
		{"https://api-12345678.duosecurity.com/oauth/v1/token", "proxy.internal:3128"},
		{"http://plain.example/", "10.0.0.5"},
		{"https://yubico.example/wsapi/2.0/verify", ""},
		{"https://127.0.0.1:8443/", ""}, // loopback is never proxied
	} {
		req, _ := http.NewRequest(http.MethodGet, tc.url, http.NoBody)
		u, err := p.For(req)
		got := ""
		if u != nil {
			got = u.Host
		}
		if err != nil || got != tc.want {
			t.Errorf("%s: proxy %q (%v), want %q", tc.url, got, err, tc.want)
		}
	}
	for addr, want := range map[string]bool{"proxy.internal:3128": true, "10.0.0.5:80": true, "10.0.0.5:3128": false, "api.example:443": false} {
		if p.IsProxyAddr(addr) != want {
			t.Errorf("IsProxyAddr(%s) = %v", addr, !want)
		}
	}
	if none := newProxy(&httpproxy.Config{}); len(none.addrs) != 0 {
		t.Fatalf("addrs without proxy: %v", none.addrs)
	}
}
