package twofactor

import (
	"context"
	"crypto/x509"
	"net"
)

// SetDuoTestServer sends every Duo connection of servers built until
// restore is called to addr (an httptest server) and trusts roots for its
// certificate. Production code has no way to set either.
func SetDuoTestServer(addr string, roots *x509.CertPool) (restore func()) {
	old := duoHooks
	duoHooks = &duoTestHooks{
		dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
		roots: roots,
	}
	return func() { duoHooks = old }
}
