package twofactor

import "crypto/x509"

// SetYubicoRootCAs makes the YubiKey OTP client trust roots (an httptest
// server's certificate) for servers built until restore is called. Tests
// point WARDEND_YUBICO_SERVER at the fake; production code has no way to
// change the trusted roots.
func SetYubicoRootCAs(roots *x509.CertPool) (restore func()) {
	old := yubicoTestRoots
	yubicoTestRoots = roots
	return func() { yubicoTestRoots = old }
}
