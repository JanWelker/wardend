package httpx

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
)

type ctxKey int

const (
	ctxClientIP ctxKey = iota
)

// ClientIP returns the client IP resolved by the ClientIPMiddleware.
func ClientIP(ctx context.Context) (netip.Addr, bool) {
	a, ok := ctx.Value(ctxClientIP).(netip.Addr)
	return a, ok
}

// ClientIPString returns the client IP as a string, or "" when unknown.
func ClientIPString(ctx context.Context) string {
	if a, ok := ClientIP(ctx); ok {
		return a.String()
	}
	return ""
}

// WithClientIP returns ctx carrying ip (for tests and internal calls).
func WithClientIP(ctx context.Context, ip netip.Addr) context.Context {
	return context.WithValue(ctx, ctxClientIP, ip)
}

// IPResolver determines the client IP of a request.
//
// The TCP peer address is the client unless the peer is a trusted proxy. Only
// then is Header consulted. For X-Forwarded-For, every occurrence of the
// header is read and the list is walked from the right, skipping trusted
// proxies; the first untrusted address is the client. Taking the leftmost
// value, as some servers do, lets any client spoof its IP and evade rate
// limits.
type IPResolver struct {
	Trusted []netip.Prefix
	Header  string // canonical header name
	// Log, when set, gets one warning the first time a loopback or private
	// peer that is not trusted sends Header: almost always a reverse proxy
	// missing from WARDEND_TRUSTED_PROXIES, which makes every client share
	// the proxy's address (and its rate limits).
	Log    *slog.Logger
	warned atomic.Bool
}

// NewIPResolver returns a resolver honouring header only from trusted proxies.
func NewIPResolver(trusted []netip.Prefix, header string) *IPResolver {
	if header == "" {
		header = "X-Forwarded-For"
	}
	return &IPResolver{Trusted: trusted, Header: http.CanonicalHeaderKey(header)}
}

func (p *IPResolver) trusted(a netip.Addr) bool {
	for _, pr := range p.Trusted {
		if pr.Contains(a) {
			return true
		}
	}
	return false
}

// Resolve returns the client IP of r.
func (p *IPResolver) Resolve(r *http.Request) netip.Addr {
	peer := parseRemoteAddr(r.RemoteAddr)
	if !peer.IsValid() {
		return peer
	}
	if !p.trusted(peer) {
		if p.Log != nil && (peer.IsLoopback() || peer.IsPrivate()) && r.Header.Get(p.Header) != "" &&
			p.warned.CompareAndSwap(false, true) {
			p.Log.Warn("client IP header from an untrusted proxy address ignored; all clients behind it share one "+
				"address for rate limits and logs. Add the proxy to WARDEND_TRUSTED_PROXIES if it is yours",
				"peer", peer.String(), "header", p.Header)
		}
		return peer
	}
	values := r.Header.Values(p.Header)
	if len(values) == 0 {
		return peer
	}
	if p.Header != "X-Forwarded-For" {
		// Single-value headers set by the proxy itself; use the last occurrence
		// (the one the trusted proxy appended or overwrote).
		if a, ok := parseIP(values[len(values)-1]); ok {
			return a
		}
		return peer
	}
	var entries []string
	for _, v := range values {
		entries = append(entries, strings.Split(v, ",")...)
	}
	for i := len(entries) - 1; i >= 0; i-- {
		a, ok := parseIP(entries[i])
		if !ok {
			// A malformed hop means we cannot trust anything left of it.
			return peer
		}
		if !p.trusted(a) {
			return a
		}
	}
	// Every hop is a trusted proxy: the leftmost is the best we know.
	if a, ok := parseIP(entries[0]); ok {
		return a
	}
	return peer
}

// Middleware stores the resolved client IP in the request context.
func (p *IPResolver) Middleware() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := p.Resolve(r)
			next.ServeHTTP(w, r.WithContext(WithClientIP(r.Context(), ip)))
		})
	}
}

func parseRemoteAddr(s string) netip.Addr {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap()
	}
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		host = s
	}
	a, _ := parseIP(host)
	return a
}

func parseIP(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	if i := strings.IndexByte(s, '%'); i >= 0 { // drop IPv6 zone
		s = s[:i]
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}
