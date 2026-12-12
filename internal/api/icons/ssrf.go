package icons

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
)

// errBlockedAddr is returned from the dialer's Control hook for any address
// that is not a global unicast address.
var errBlockedAddr = errors.New("blocked address")

var errBlockedURL = errors.New("blocked url")

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Ranges that are not "global" but that netip's IsGlobalUnicast/IsPrivate
// do not cover.
var blockedV4 = mustPrefixes(
	"0.0.0.0/8",       // "this network"
	"100.64.0.0/10",   // carrier-grade NAT
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation
	"192.31.196.0/24", // AS112
	"192.52.193.0/24",
	"192.88.99.0/24", // deprecated 6to4 relay anycast
	"192.175.48.0/24",
	"168.63.129.16/32", // Azure WireServer / platform DNS, a public-looking address on every Azure VM
	"198.18.0.0/15",    // benchmarking
	"198.51.100.0/24",  // documentation
	"203.0.113.0/24",   // documentation
	"240.0.0.0/4",      // reserved + broadcast
)

var blockedV6 = mustPrefixes(
	"::/96",             // unspecified, loopback, deprecated IPv4-compatible
	"::ffff:0:0:0/96",   // IPv4-translated (SIIT)
	"64:ff9b:1::/48",    // local-use NAT64
	"100::/64",          // discard-only
	"2001::/23",         // IETF protocol assignments incl. Teredo (2001::/32), ORCHID
	"2001:db8::/32",     // documentation
	"2002::/16",         // 6to4: embedded IPv4 is checked below, but nothing legit needs it
	"3fff::/20",         // documentation
	"5f00::/16",         // SRv6 SIDs
	"fc00::/7",          // unique local
	"fe80::/10",         // link-local
	"fec0::/10",         // deprecated site-local
	"ff00::/8",          // multicast
	"2620:4f:8000::/48", // direct delegation AS112
)

// globalV6 is the only block IANA has delegated for global unicast use;
// netip.IsGlobalUnicast also accepts the unallocated rest of the space
// (4000::/3, 8000::/1, ...), which is reserved and must not be dialled.
var globalV6 = netip.MustParsePrefix("2000::/3")

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// isBlockedAddr reports whether a must never be contacted: anything that is
// not a global unicast address, including IPv6 forms that embed a blocked
// IPv4 address (IPv4-mapped, NAT64 64:ff9b::/96).
func isBlockedAddr(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	a = a.WithZone("").Unmap()
	if a.Is4() {
		if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() {
			return true
		}
		for _, p := range blockedV4 {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if nat64.Contains(a) {
		b := a.As16()
		return isBlockedAddr(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsInterfaceLocalMulticast() || !globalV6.Contains(a) {
		return true
	}
	for _, p := range blockedV6 {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// testHooks lets tests reach httptest servers. It is a package-private
// variable that only _test.go files assign; it is not reachable from
// configuration or the environment.
type testHooks struct {
	// resolve replaces DNS for a host name.
	resolve func(host string) []netip.Addr
	// dialPort maps the requested port to the real one.
	dialPort func(port string) string
	// allow exempts an address from the blocklist (and from the 80/443 rule).
	allow func(ip netip.Addr, port int) bool
}

var hooks atomic.Pointer[testHooks]

func allowedPort(p int) bool { return p == 80 || p == 443 }

// control runs after DNS resolution, immediately before connect(2), for
// every address the dialer tries (so DNS rebinding and redirects cannot
// slip past it).
func control(_, address string, _ syscall.RawConn) error {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return errBlockedAddr
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return errBlockedAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return errBlockedAddr
	}
	if h := hooks.Load(); h != nil && h.allow != nil && h.allow(ip.Unmap(), port) {
		return nil
	}
	if !allowedPort(port) || isBlockedAddr(ip) {
		return fmt.Errorf("%w: %s", errBlockedAddr, ip.Unmap())
	}
	return nil
}

// checkURL validates one request URL, for the first request, every
// discovered icon URL and every redirect hop. deny (WARDEND_ICON_DENY_REGEX,
// may be nil) is matched against the normalised host of every one of them, so
// a page or redirect on an allowed domain cannot send the server to a denied
// host.
func checkURL(u *url.URL, deny *regexp.Regexp) error {
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: scheme", errBlockedURL)
	}
	if u.User != nil {
		return fmt.Errorf("%w: userinfo", errBlockedURL)
	}
	host, err := ValidateDomain(u.Hostname())
	if err != nil {
		return fmt.Errorf("%w: host", errBlockedURL)
	}
	if deny != nil && deny.MatchString(host) {
		return fmt.Errorf("%w: denied host", errBlockedURL)
	}
	if p := u.Port(); p != "" && p != "80" && p != "443" {
		return fmt.Errorf("%w: port", errBlockedURL)
	}
	return nil
}

const maxRedirects = 5

// userAgent is fixed; nothing from the client request is ever forwarded.
const userAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"

// newSafeClient builds the only HTTP client the icon fetcher uses: no proxy
// from the environment (see httpx.Proxy for why), no cookies, dial-time address validation, bounded
// redirects with per-hop validation, bounded connections and timeouts.
func newSafeClient(total time.Duration, deny *regexp.Regexp) *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second, Control: control}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if h := hooks.Load(); h != nil {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				if h.dialPort != nil {
					port = h.dialPort(port)
				}
				if h.resolve != nil {
					last := errors.New("no addresses")
					for _, ip := range h.resolve(host) {
						c, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
						if err == nil {
							return c, nil
						}
						last = err
					}
					return nil, last
				}
				addr = net.JoinHostPort(host, port)
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout:    3 * time.Second,
		ResponseHeaderTimeout:  4 * time.Second,
		MaxIdleConns:           16,
		MaxIdleConnsPerHost:    2,
		MaxConnsPerHost:        4,
		IdleConnTimeout:        10 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   total,
		Jar:       nil,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("%w: too many redirects", errBlockedURL)
			}
			return checkURL(req.URL, deny)
		},
	}
}
