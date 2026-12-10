package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// KeyFile is the name of the JWT signing key in the data directory.
const KeyFile = "rsa_key.pem"

const rsaBits = 2048

// LoadOrCreateKey loads the RSA signing key from dataDir, generating it on
// first start. The file is created with mode 0600 and O_EXCL; an existing
// file readable by group or others is refused, because anyone who can read it
// can mint access tokens for every user.
func LoadOrCreateKey(dataDir string) (*rsa.PrivateKey, error) {
	path := filepath.Join(dataDir, KeyFile)
	b, err := os.ReadFile(path) //nolint:gosec // G304: path is the operator-configured data dir plus a constant name
	if errors.Is(err, fs.ErrNotExist) {
		return createKey(path)
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s has mode %o; it must not be accessible by group or others (chmod 600)", path, st.Mode().Perm())
	}
	return parseKey(b)
}

func createKey(path string) (*rsa.PrivateKey, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	key, err := rsa.GenerateKey(rand.Reader, rsaBits)
	if err != nil {
		return nil, fmt.Errorf("generate RSA key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: operator-configured data dir plus a constant name
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			// Another process created it concurrently; use theirs.
			b, rerr := os.ReadFile(path) //nolint:gosec // G304: same constant-name path as above
			if rerr != nil {
				return nil, rerr
			}
			return parseKey(b)
		}
		return nil, fmt.Errorf("create %s: %w", path, err)
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return key, nil
}

func parseKey(b []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("JWT key file: no PEM block")
	}
	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY": // vaultwarden's rsa_key.pem
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("JWT key file: unexpected PEM type %q", block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("JWT key file: %w", err)
	}
	rk, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("JWT key file: not an RSA key")
	}
	if rk.N.BitLen() < rsaBits {
		return nil, fmt.Errorf("JWT key file: RSA key of %d bits is too small", rk.N.BitLen())
	}
	return rk, nil
}
