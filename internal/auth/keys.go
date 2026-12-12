package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/JanWelker/wardend/internal/crypto"
)

// KeyFile is the name of the JWT signing key in the data directory.
const KeyFile = "rsa_key.pem"

const rsaBits = 2048

// LoadOrCreateKey loads the RSA signing key from dataDir, generating it on
// first start. See LoadOrCreateKeyWith.
func LoadOrCreateKey(dataDir string) (*rsa.PrivateKey, error) {
	return LoadOrCreateKeyWith(dataDir, KeyOptions{})
}

// LoadOrCreateKeyWith loads the RSA signing key from dataDir, generating it
// on first start. The file is created with mode 0600 and O_EXCL. An existing
// file readable by group or others is tightened to 0600 (see readKeyFile),
// because anyone who can read it can mint access tokens for every user.
func LoadOrCreateKeyWith(dataDir string, o KeyOptions) (*rsa.PrivateKey, error) {
	path := filepath.Join(dataDir, KeyFile)
	b, err := readKeyFile(path, o)
	if errors.Is(err, fs.ErrNotExist) {
		if err := o.beforeCreate(KeyFile); err != nil {
			return nil, err
		}
		return createKey(path)
	}
	if err != nil {
		return nil, err
	}
	return parseKey(b)
}

// KeyOptions are the optional parts of loading the key files.
type KeyOptions struct {
	// Log receives the warning when a key file's mode is tightened
	// (slog.Default when nil).
	Log *slog.Logger
	// BeforeCreate, when set, runs before a key file that does not exist is
	// created, with the file's name. An error stops the start before the
	// file exists. The server uses it to record in the database that the
	// sessions issued under the previous key must end (server.New).
	BeforeCreate func(file string) error

	// chmod changes the mode of the open key file; tests replace it to
	// simulate a file the server may not change.
	chmod func(f *os.File, mode fs.FileMode) error
}

func (o KeyOptions) beforeCreate(file string) error {
	if o.BeforeCreate == nil {
		return nil
	}
	return o.BeforeCreate(file)
}

// readKeyFile reads an existing key file. A key file must be readable by its
// owner only. When the file is a regular file (not a symbolic link) with
// group or other permission bits, its mode is set to 0600 and a warning is
// logged: a Kubernetes fsGroup ownership change makes every file of the
// volume group-readable (0660), and in an image without a shell the
// operator has no way to run chmod, so refusing would stop the server for
// good. When the mode cannot be changed (another owner, a read-only
// filesystem) or the path is a symbolic link, the start is refused with the
// fix in the message.
func readKeyFile(path string, o KeyOptions) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: path is the operator-configured data dir plus a constant name
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if perm := st.Mode().Perm(); perm&0o077 != 0 {
		if err := tightenKeyFile(path, f, st, o); err != nil {
			return nil, err
		}
		log := o.Log
		if log == nil {
			log = slog.Default()
		}
		log.Warn("key file was readable by group or others; its mode is now 0600. "+
			"Find out who could read it: a copy of the key outlives this change",
			"file", path, "old_mode", fmt.Sprintf("%04o", perm))
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return b, nil
}

// tightenKeyFile sets the mode of the open key file f to 0600. It changes the
// open file, not the path, so a path swapped meanwhile is not followed, and
// only when the path itself is that regular file: the target of a symbolic
// link may be shared with something else and is left to the operator.
func tightenKeyFile(path string, f *os.File, st fs.FileInfo, o KeyOptions) error {
	perm := st.Mode().Perm()
	lst, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if lst.Mode()&fs.ModeSymlink != 0 || !os.SameFile(st, lst) {
		return fmt.Errorf("%s has mode %o and is a symbolic link; it must not be accessible by group or others: "+
			"give the file it points to mode 0600 (chmod 600), or replace the link with the file", path, perm)
	}
	chmod := o.chmod
	if chmod == nil {
		chmod = (*os.File).Chmod
	}
	if err := chmod(f, 0o600); err != nil {
		return fmt.Errorf("%s has mode %o; it must not be accessible by group or others, and the server cannot change it (%w): "+
			"make the file owned by the user the server runs as (uid %d) on a writable volume so the server fixes the mode itself, "+
			"or set mode 0600 (chmod 600) from outside the container", path, perm, err, os.Geteuid())
	}
	return nil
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

// CodeKeyFile is the name of the secret behind crypto.HashCode in the data
// directory.
const CodeKeyFile = "code.key"

// LoadOrCreateCodeKey loads the 32-byte secret that keys crypto.HashCode
// (low-entropy codes such as mailed 6-digit codes), generating it on first
// start with mode 0600 and O_EXCL like the JWT key. It lives next to the JWT
// key and deliberately outside the database: a leaked database must not be
// enough to reverse the stored code hashes. Losing the file invalidates the
// codes that are currently pending, and the server then ends every session
// (server.New), as for a new signing key.
func LoadOrCreateCodeKey(dataDir string) (crypto.CodeKey, error) {
	return LoadOrCreateCodeKeyWith(dataDir, KeyOptions{})
}

// LoadOrCreateCodeKeyWith is LoadOrCreateCodeKey with options; the file mode
// is handled as for the signing key (readKeyFile).
func LoadOrCreateCodeKeyWith(dataDir string, o KeyOptions) (crypto.CodeKey, error) {
	path := filepath.Join(dataDir, CodeKeyFile)
	b, err := readKeyFile(path, o)
	if errors.Is(err, fs.ErrNotExist) {
		if err := o.beforeCreate(CodeKeyFile); err != nil {
			return nil, err
		}
		return createCodeKey(path)
	}
	if err != nil {
		return nil, err
	}
	return parseCodeKey(b)
}

func createCodeKey(path string) (crypto.CodeKey, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	key := crypto.RandomBytes(crypto.CodeSecretLen)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: operator-configured data dir plus a constant name
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			b, rerr := os.ReadFile(path) //nolint:gosec // G304: same constant-name path as above
			if rerr != nil {
				return nil, rerr
			}
			return parseCodeKey(b)
		}
		return nil, fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := f.WriteString(hex.EncodeToString(key) + "\n"); err != nil {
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

func parseCodeKey(b []byte) (crypto.CodeKey, error) {
	key, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s: not hex-encoded; expected %d hex-encoded bytes", CodeKeyFile, crypto.CodeSecretLen)
	}
	if len(key) < crypto.CodeSecretLen {
		return nil, fmt.Errorf("%s: key of %d bytes is too short; expected %d hex-encoded bytes", CodeKeyFile, len(key), crypto.CodeSecretLen)
	}
	if len(key) != crypto.CodeSecretLen {
		return nil, fmt.Errorf("%s: key of %d bytes; expected %d hex-encoded bytes", CodeKeyFile, len(key), crypto.CodeSecretLen)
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

// SigningKeyID identifies the signing key without revealing anything about
// it: the hex SHA-256 of its public key. The server stores it to notice a
// replaced key at the next start (server.New).
func SigningKeyID(key *rsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// CodeKeyID identifies the code key: an HMAC under a key derived from it
// for this purpose only, so the stored value says nothing about the codes
// it protects.
func CodeKeyID(key crypto.CodeKey) string {
	return crypto.HashCode(key, crypto.PurposeKeyID, "")
}

// Key files named by WARDEND_RSA_KEY_FILE and WARDEND_CODE_KEY_FILE live
// outside the data directory, typically a mounted Kubernetes or Docker
// secret. The server only reads them: it never creates, rewrites or chmods
// such a file, because the mount is read-only, the file belongs to the
// orchestrator, and a key the server made up would silently differ from the
// one the operator keeps (and backs up) in the secret store.

// maxKeyFileSize bounds what is read from an operator-named key file; both
// key formats are a few kilobytes at most.
const maxKeyFileSize = 64 << 10

// LoadKeyFrom reads the signing key from path, a file outside the data
// directory (WARDEND_RSA_KEY_FILE). The file must exist, pass
// readExternalKeyFile's checks and hold an RSA private key of at least 2048
// bits in PEM (PKCS #8 "PRIVATE KEY", as the server writes it, or PKCS #1
// "RSA PRIVATE KEY"); anything else refuses the start.
func LoadKeyFrom(path string) (*rsa.PrivateKey, error) {
	b, err := readExternalKeyFile(path)
	if err != nil {
		return nil, err
	}
	key, err := parseKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

// LoadCodeKeyFrom reads the code key from path, a file outside the data
// directory (WARDEND_CODE_KEY_FILE), in the format of code.key: 32 bytes,
// hex-encoded, surrounding white space ignored.
func LoadCodeKeyFrom(path string) (crypto.CodeKey, error) {
	b, err := readExternalKeyFile(path)
	if err != nil {
		return nil, err
	}
	key, err := parseCodeKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

// readExternalKeyFile reads a key file the server does not own. Symbolic
// links are followed (a Kubernetes secret volume links every key through
// ..data to a timestamped directory) and the file reached must be a regular
// file. Its mode must give others no access at all and nobody but the owner
// write access; group read is allowed, because a secret volume with an
// fsGroup makes its files 0440 owned by root and that group, and the server
// reads them through the group. The directory, the owner and the file system
// are not checked: they belong to the orchestrator. Nothing is changed: a
// file that fails the check refuses the start with the fix in the message.
func readExternalKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the path is an operator setting by design
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%s does not exist; the server does not create a key file named by this setting: "+
				"put the key there (for an existing installation the file of the same name in the data directory), "+
				"or unset the setting to keep the key in the data directory", path)
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	perm := st.Mode().Perm()
	if perm&0o007 != 0 {
		return nil, fmt.Errorf("%s has mode %04o and is accessible by others; give it mode 0400, or 0440 "+
			"when the server reads it through its group (Kubernetes: defaultMode 0440 with fsGroup; Docker: the secret's mode)", path, perm)
	}
	if perm&0o020 != 0 {
		return nil, fmt.Errorf("%s has mode %04o and is writable by its group; give it mode 0400 or 0440", path, perm)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(b) > maxKeyFileSize {
		return nil, fmt.Errorf("%s is larger than %d bytes: not a key file", path, maxKeyFileSize)
	}
	return b, nil
}

// StaleKeyFile describes a key file left in the data directory while the
// key is read from elsewhere.
type StaleKeyFile int

const (
	NoStaleKeyFile    StaleKeyFile = iota // none, or it is the configured file itself
	StaleSameKey                          // a copy of the key in use
	StaleDifferentKey                     // another key, or a file that does not parse
)

// CheckStaleKeyFile looks for the key file name (KeyFile or CodeKeyFile) in
// dataDir when the key in use, with identifier id (SigningKeyID,
// CodeKeyID), was read from external. The file is only read, never changed
// or removed: deleting a key is the operator's decision.
func CheckStaleKeyFile(dataDir, name, external, id string) StaleKeyFile {
	path := filepath.Join(dataDir, name)
	st, err := os.Stat(path)
	if err != nil {
		return NoStaleKeyFile
	}
	if ext, err := os.Stat(external); err == nil && os.SameFile(st, ext) {
		return NoStaleKeyFile
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: operator-configured data dir plus a constant name
	if err != nil || len(b) > maxKeyFileSize {
		return StaleDifferentKey
	}
	var got string
	switch name {
	case KeyFile:
		k, err := parseKey(b)
		if err != nil {
			return StaleDifferentKey
		}
		if got, err = SigningKeyID(k); err != nil {
			return StaleDifferentKey
		}
	case CodeKeyFile:
		k, err := parseCodeKey(b)
		if err != nil {
			return StaleDifferentKey
		}
		got = CodeKeyID(k)
	default:
		return StaleDifferentKey
	}
	if crypto.ConstantTimeEqual(got, id) {
		return StaleSameKey
	}
	return StaleDifferentKey
}
