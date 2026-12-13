package httpx

import (
	"net"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/http/httpproxy"
)

// The proxy rule for outbound HTTP clients: a client whose destination the
// server fixes or pins (push relay, SSO provider, YubiCloud or the
// configured Yubico server, Have I Been Pwned, Duo hosts pinned to
// *.duosecurity.com) honours HTTPS_PROXY, HTTP_PROXY and NO_PROXY, so an
// installation with proxy-only egress works. The icon client, whose
// destinations vault users choose, never uses a proxy: its private-address
// check runs on the address it dials, and through a proxy that would be
// the proxy's address while the proxy reached the real target unchecked.
// The healthcheck talks to the local server and uses no proxy either.

// RefuseRedirects is the CheckRedirect of every outbound client whose
// destination the server fixes or pins: the response to the first request
// is returned as it is, a redirect included. Following one would send the
// request, with its credentials (an API key header, a client secret, a
// token), to a host nobody configured; Go strips only Authorization and
// Cookie on a cross-host redirect. The icon client, which must follow
// redirects, checks every hop instead.
func RefuseRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Proxy is the transport Proxy function of the rule above: the environment's
// proxy settings, read once.
type Proxy struct {
	fn    func(*url.URL) (*url.URL, error)
	addrs map[string]bool
}

// ProxyFromEnv reads HTTPS_PROXY, HTTP_PROXY and NO_PROXY (and their lower
// case forms).
func ProxyFromEnv() *Proxy {
	return newProxy(httpproxy.FromEnvironment())
}

func newProxy(c *httpproxy.Config) *Proxy {
	p := &Proxy{fn: c.ProxyFunc(), addrs: map[string]bool{}}
	for _, raw := range []string{c.HTTPProxy, c.HTTPSProxy} {
		if a := proxyDialAddr(raw); a != "" {
			p.addrs[a] = true
		}
	}
	return p
}

// For is the http.Transport Proxy function.
func (p *Proxy) For(r *http.Request) (*url.URL, error) { return p.fn(r.URL) }

// IsProxyAddr reports whether addr (host:port, as a transport dials it) is
// a configured proxy. A dialer that checks destination addresses lets this
// one through: the operator configured it, and the request's real host is
// still validated by name and by TLS.
func (p *Proxy) IsProxyAddr(addr string) bool { return p.addrs[addr] }

// proxyDialAddr is the host:port a transport dials for the proxy URL raw,
// with the same defaults as net/http (a URL without scheme is http).
func proxyDialAddr(raw string) string {
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443", "socks5": "1080", "socks5h": "1080"}[u.Scheme]
	}
	return net.JoinHostPort(u.Hostname(), port)
}
