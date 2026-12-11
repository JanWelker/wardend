package icons

import (
	"net/netip"
	"strconv"

	"github.com/JanWelker/wardend/internal/config"
)

// UseFakeNet replaces DNS and the dial blocklist so that every host name
// reaches 127.0.0.1:port, except names in private, which resolve to a
// still-blocked private address. It returns the restore function. Only
// _test.go files can call it.
func UseFakeNet(port string, private ...string) func() {
	hooks.Store(fakeHooks(port, private...))
	return func() { hooks.Store(nil) }
}

func fakeHooks(port string, private ...string) *testHooks {
	priv := map[string]bool{}
	for _, p := range private {
		priv[p] = true
	}
	return &testHooks{
		resolve: func(host string) []netip.Addr {
			if priv[host] {
				return []netip.Addr{netip.MustParseAddr("10.9.8.7")}
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		},
		dialPort: func(string) string { return port },
		allow:    func(ip netip.Addr, p int) bool { return ip.IsLoopback() && strconv.Itoa(p) == port },
	}
}

// ReadSettingsForTest exposes config validation.
func ReadSettingsForTest(c *config.Config) (any, error) { return readSettings(c) }
