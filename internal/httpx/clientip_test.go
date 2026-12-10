package httpx

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func prefixes(t testing.TB, s ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, e := range s {
		out = append(out, netip.MustParsePrefix(e))
	}
	return out
}

func reqFrom(peer string, hdr map[string][]string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	r.RemoteAddr = peer
	for k, vs := range hdr {
		for _, v := range vs {
			r.Header.Add(k, v)
		}
	}
	return r
}

func TestIPResolverXFF(t *testing.T) {
	xff := func(v ...string) map[string][]string { return map[string][]string{"X-Forwarded-For": v} }
	tests := []struct {
		name    string
		trusted []string
		peer    string
		hdr     map[string][]string
		want    string
	}{
		{"no trusted proxies ignores XFF", nil, "203.0.113.9:4000", xff("1.2.3.4"), "203.0.113.9"},
		{"untrusted peer ignores XFF", []string{"10.0.0.0/8"}, "203.0.113.9:4000", xff("1.2.3.4"), "203.0.113.9"},
		{"trusted peer no header", []string{"10.0.0.0/8"}, "10.0.0.1:80", nil, "10.0.0.1"},
		{"trusted peer single entry", []string{"10.0.0.0/8"}, "10.0.0.1:80", xff("198.51.100.7"), "198.51.100.7"},
		{"rightmost untrusted wins over spoofed leftmost", []string{"10.0.0.0/8"}, "10.0.0.1:80",
			xff("6.6.6.6, 198.51.100.7"), "198.51.100.7"},
		{"skips trusted hops on the right", []string{"10.0.0.0/8"}, "10.0.0.1:80",
			xff("6.6.6.6, 198.51.100.7, 10.0.0.5, 10.0.0.6"), "198.51.100.7"},
		{"multiple header lines", []string{"10.0.0.0/8"}, "10.0.0.1:80",
			xff("6.6.6.6", "198.51.100.7, 10.0.0.5"), "198.51.100.7"},
		{"spoofed line first, proxy appended second", []string{"10.0.0.0/8"}, "10.0.0.1:80",
			xff("1.1.1.1, 2.2.2.2", "198.51.100.7"), "198.51.100.7"},
		{"malformed hop falls back to peer", []string{"10.0.0.0/8"}, "10.0.0.1:80",
			xff("198.51.100.7, garbage"), "10.0.0.1"},
		{"malformed hop in middle falls back to peer", []string{"10.0.0.0/8"}, "10.0.0.1:80",
			xff("6.6.6.6, garbage, 10.0.0.5"), "10.0.0.1"},
		{"empty header value falls back to peer", []string{"10.0.0.0/8"}, "10.0.0.1:80", xff(""), "10.0.0.1"},
		{"all hops trusted uses leftmost", []string{"10.0.0.0/8"}, "10.0.0.1:80", xff("10.1.1.1, 10.2.2.2"), "10.1.1.1"},
		{"whitespace tolerated", []string{"10.0.0.0/8"}, "10.0.0.1:80", xff("  198.51.100.7  ,10.0.0.5"), "198.51.100.7"},
		{"ipv6 client", []string{"10.0.0.0/8"}, "10.0.0.1:80", xff("2001:db8::5"), "2001:db8::5"},
		{"bracketed ipv6 hop", []string{"10.0.0.0/8"}, "10.0.0.1:80", xff("[2001:db8::5]"), "2001:db8::5"},
		{"ipv6 zone dropped", []string{"10.0.0.0/8"}, "10.0.0.1:80", xff("fe80::1%eth0"), "fe80::1"},
		{"mapped hop unmapped", []string{"10.0.0.0/8"}, "10.0.0.1:80", xff("::ffff:198.51.100.7"), "198.51.100.7"},
		{"mapped hop matches trusted v4 prefix", []string{"10.0.0.0/8"}, "10.0.0.1:80",
			xff("198.51.100.7, ::ffff:10.0.0.9"), "198.51.100.7"},
		{"ipv6 trusted peer", []string{"2001:db8::/32"}, "[2001:db8::1]:443", xff("198.51.100.7"), "198.51.100.7"},
		{"ipv6 untrusted peer", []string{"2001:db8::/32"}, "[2001:dead::1]:443", xff("198.51.100.7"), "2001:dead::1"},
		{"mapped peer unmapped and trusted", []string{"1.2.3.4/32"}, "[::ffff:1.2.3.4]:80", xff("198.51.100.7"), "198.51.100.7"},
		{"mapped peer untrusted reported unmapped", nil, "[::ffff:1.2.3.4]:80", nil, "1.2.3.4"},
		{"peer without port", nil, "203.0.113.9", nil, "203.0.113.9"},
		{"X-Real-IP ignored in XFF mode", []string{"10.0.0.0/8"}, "10.0.0.1:80",
			map[string][]string{"X-Real-Ip": {"9.9.9.9"}}, "10.0.0.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := NewIPResolver(prefixes(t, tt.trusted...), "")
			if got := res.Resolve(reqFrom(tt.peer, tt.hdr)); got.String() != tt.want {
				t.Errorf("got %s want %s", got, tt.want)
			}
		})
	}
}

// L6: a proxy missing from the trusted list is reported once.
func TestIPResolverWarnsUntrustedLocalProxy(t *testing.T) {
	var buf bytes.Buffer
	res := NewIPResolver(prefixes(t, "10.0.0.0/8"), "")
	res.Log = slog.New(slog.NewTextHandler(&buf, nil))
	xff := map[string][]string{"X-Forwarded-For": {"1.2.3.4"}}
	res.Resolve(reqFrom("203.0.113.9:1", xff)) // public peer: just a client
	res.Resolve(reqFrom("127.0.0.1:1", nil))   // no header
	res.Resolve(reqFrom("10.1.1.1:1", xff))    // trusted
	if buf.Len() != 0 {
		t.Fatalf("unexpected warning: %s", buf.String())
	}
	for range 3 {
		if got := res.Resolve(reqFrom("172.17.0.1:1", xff)); got.String() != "172.17.0.1" {
			t.Fatalf("untrusted header honoured: %s", got)
		}
	}
	if n := strings.Count(buf.String(), "level=WARN"); n != 1 {
		t.Fatalf("%d warnings: %s", n, buf.String())
	}
}

func TestIPResolverInvalidPeer(t *testing.T) {
	res := NewIPResolver(prefixes(t, "0.0.0.0/0"), "")
	got := res.Resolve(reqFrom("not-an-addr", map[string][]string{"X-Forwarded-For": {"1.2.3.4"}}))
	if got.IsValid() {
		t.Errorf("invalid peer should yield invalid addr, got %s", got)
	}
	if IPKey(got) != "ip:unknown" {
		t.Error("invalid addr should map to unknown key")
	}
}

func TestIPResolverSingleValueHeader(t *testing.T) {
	trusted := prefixes(t, "10.0.0.0/8")
	tests := []struct {
		name   string
		header string
		peer   string
		hdr    map[string][]string
		want   string
	}{
		{"X-Real-IP from trusted", "X-Real-IP", "10.0.0.1:80", map[string][]string{"X-Real-Ip": {"198.51.100.7"}}, "198.51.100.7"},
		{"lowercase header name canonicalised", "x-real-ip", "10.0.0.1:80", map[string][]string{"X-Real-Ip": {"198.51.100.7"}}, "198.51.100.7"},
		{"X-Real-IP from untrusted ignored", "X-Real-IP", "203.0.113.9:1", map[string][]string{"X-Real-Ip": {"198.51.100.7"}}, "203.0.113.9"},
		{"X-Real-IP malformed", "X-Real-IP", "10.0.0.1:80", map[string][]string{"X-Real-Ip": {"nope"}}, "10.0.0.1"},
		{"X-Real-IP absent", "X-Real-IP", "10.0.0.1:80", nil, "10.0.0.1"},
		{"last occurrence used", "X-Real-IP", "10.0.0.1:80", map[string][]string{"X-Real-Ip": {"6.6.6.6", "198.51.100.7"}}, "198.51.100.7"},
		{"XFF ignored in X-Real-IP mode", "X-Real-IP", "10.0.0.1:80", map[string][]string{"X-Forwarded-For": {"6.6.6.6"}}, "10.0.0.1"},
		{"CF-Connecting-IP", "CF-Connecting-IP", "10.0.0.1:80", map[string][]string{"Cf-Connecting-Ip": {"2001:db8::9"}}, "2001:db8::9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := NewIPResolver(trusted, tt.header)
			if got := res.Resolve(reqFrom(tt.peer, tt.hdr)); got.String() != tt.want {
				t.Errorf("got %s want %s", got, tt.want)
			}
		})
	}
}

func TestIPResolverMiddleware(t *testing.T) {
	res := NewIPResolver(prefixes(t, "10.0.0.0/8"), "")
	var got netip.Addr
	var gotStr string
	h := res.Middleware()(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got, _ = ClientIP(r.Context())
		gotStr = ClientIPString(r.Context())
	}))
	h.ServeHTTP(httptest.NewRecorder(), reqFrom("10.0.0.1:1", map[string][]string{"X-Forwarded-For": {"198.51.100.7"}}))
	if got.String() != "198.51.100.7" || gotStr != "198.51.100.7" {
		t.Errorf("got %s / %q", got, gotStr)
	}
	if _, ok := ClientIP(context.Background()); ok {
		t.Error("empty context should have no IP")
	}
	if ClientIPString(context.Background()) != "" {
		t.Error("empty context should give empty string")
	}
}
