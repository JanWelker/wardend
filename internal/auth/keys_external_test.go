package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/crypto"
)

func pemKey(t *testing.T, bits int, pkcs1 bool) ([]byte, *rsa.PrivateKey) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	if pkcs1 {
		return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}), k
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), k
}

func codeKeyText() []byte {
	return []byte(hex.EncodeToString(crypto.RandomBytes(crypto.CodeSecretLen)) + "\n")
}

// secretVolume lays files out the way the kubelet projects a Secret: the
// files in a timestamped directory, "..data" linking to it, and each key a
// link through "..data". The directory and files are read-only (mode 0440,
// directories 0550), as on a read-only mount with fsGroup.
func secretVolume(t *testing.T, files map[string][]byte) string {
	t.Helper()
	root := t.TempDir()
	ts := filepath.Join(root, "..2026_12_12_00_00_00.000000001")
	if err := os.Mkdir(ts, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, b := range files {
		p := filepath.Join(ts, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o440); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..data", name), filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Base(ts), filepath.Join(root, "..data")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{ts, root} {
		if err := os.Chmod(d, 0o550); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_ = os.Chmod(root, 0o700)
		_ = os.Chmod(ts, 0o700)
	})
	return root
}

// Keys from a projected secret (links, mode 0440, read-only directories)
// load, and nothing in the volume is changed: no file created, no mode
// tightened.
func TestLoadKeysFromSecretVolume(t *testing.T) {
	for _, pkcs1 := range []bool{false, true} {
		pk, want := pemKey(t, 2048, pkcs1)
		ck := codeKeyText()
		vol := secretVolume(t, map[string][]byte{KeyFile: pk, CodeKeyFile: ck})
		before, err := os.ReadDir(vol)
		if err != nil {
			t.Fatal(err)
		}
		key, err := LoadKeyFrom(filepath.Join(vol, KeyFile))
		if err != nil {
			t.Fatalf("pkcs1=%v: %v", pkcs1, err)
		}
		if !key.Equal(want) {
			t.Fatal("other signing key loaded")
		}
		code, err := LoadCodeKeyFrom(filepath.Join(vol, CodeKeyFile))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(code)+"\n" != string(ck) {
			t.Fatal("other code key loaded")
		}
		after, err := os.ReadDir(vol)
		if err != nil {
			t.Fatal(err)
		}
		if len(after) != len(before) {
			t.Errorf("volume changed: %v -> %v", before, after)
		}
		for _, name := range []string{KeyFile, CodeKeyFile} {
			st, err := os.Stat(filepath.Join(vol, name))
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode().Perm() != 0o440 {
				t.Errorf("%s: mode changed to %04o", name, st.Mode().Perm())
			}
		}
	}
}

func writeKeyFile(t *testing.T, b []byte, perm fs.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatal(err)
	}
	return p
}

// files makes the test files of one case.
type files struct {
	dir   string
	write func([]byte, fs.FileMode) string
}

// A file that is missing, malformed, too weak or too open refuses the
// start with a message that says which, and is never replaced or changed.
func TestLoadExternalKeyRefusals(t *testing.T) {
	good, _ := pemKey(t, 2048, false)
	weak, _ := pemKey(t, 1024, false)
	loadSig := func(p string) error { _, err := LoadKeyFrom(p); return err }
	loadCode := func(p string) error { _, err := LoadCodeKeyFrom(p); return err }
	for _, c := range []struct {
		name string
		load func(string) error
		path func(f files) string
		want string
	}{
		{"signing missing", loadSig, func(f files) string { return filepath.Join(f.dir, "nope") }, "does not exist"},
		{"code missing", loadCode, func(f files) string { return filepath.Join(f.dir, "nope") }, "does not exist"},
		{"signing not PEM", loadSig, func(f files) string { return f.write([]byte("hello"), 0o400) }, "no PEM block"},
		{"signing wrong PEM type", loadSig, func(f files) string {
			return f.write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}}), 0o400)
		}, "unexpected PEM type"},
		{"signing too small", loadSig, func(f files) string { return f.write(weak, 0o400) }, "too small"},
		{"code not hex", loadCode, func(f files) string { return f.write([]byte("zz\n"), 0o400) }, "not hex-encoded"},
		{"code too short", loadCode, func(f files) string { return f.write([]byte("00112233\n"), 0o400) }, "too short"},
		{"signing readable by others", loadSig, func(f files) string { return f.write(good, 0o644) }, "accessible by others"},
		{"code readable by others", loadCode, func(f files) string { return f.write(codeKeyText(), 0o444) }, "accessible by others"},
		{"signing group writable", loadSig, func(f files) string { return f.write(good, 0o460) }, "writable by its group"},
		{"directory", loadSig, func(f files) string { return f.dir }, "not a regular file"},
		{"too large", loadSig, func(f files) string {
			return f.write([]byte(strings.Repeat("a", maxKeyFileSize+1)), 0o400)
		}, "larger than"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := c.path(files{dir: t.TempDir(), write: func(b []byte, m fs.FileMode) string { return writeKeyFile(t, b, m) }})
			var before fs.FileMode
			if st, err := os.Stat(p); err == nil {
				before = st.Mode()
			}
			err := c.load(p)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if !strings.Contains(err.Error(), p) {
				t.Errorf("message does not name the file: %v", err)
			}
			if st, err := os.Stat(p); err == nil && st.Mode() != before {
				t.Errorf("mode changed %v -> %v", before, st.Mode())
			} else if err != nil && before != 0 {
				t.Errorf("file gone: %v", err)
			}
		})
	}
	// A missing file stays missing: nothing is generated.
	p := filepath.Join(t.TempDir(), "nope")
	_ = loadSig(p)
	_ = loadCode(p)
	if _, err := os.Lstat(p); err == nil {
		t.Error("a missing key file was created")
	}
}

// Group read (0440, 0640) is allowed and owner-only modes are too.
func TestLoadExternalKeyModes(t *testing.T) {
	good, _ := pemKey(t, 2048, false)
	for _, m := range []fs.FileMode{0o400, 0o440, 0o600, 0o640} {
		if _, err := LoadKeyFrom(writeKeyFile(t, good, m)); err != nil {
			t.Errorf("mode %04o: %v", m, err)
		}
		if _, err := LoadCodeKeyFrom(writeKeyFile(t, codeKeyText(), m)); err != nil {
			t.Errorf("code key mode %04o: %v", m, err)
		}
	}
}

// A key file left in the data directory is reported as a copy of the key
// in use, as a different one, or not at all when it is the named file.
func TestCheckStaleKeyFile(t *testing.T) {
	pk, k := pemKey(t, 2048, false)
	id, err := SigningKeyID(k)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := pemKey(t, 2048, false)
	ext := writeKeyFile(t, pk, 0o400)

	dir := t.TempDir()
	if got := CheckStaleKeyFile(dir, KeyFile, ext, id); got != NoStaleKeyFile {
		t.Errorf("empty data dir: %v", got)
	}
	inDir := filepath.Join(dir, KeyFile)
	if err := os.WriteFile(inDir, pk, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := CheckStaleKeyFile(dir, KeyFile, ext, id); got != StaleSameKey {
		t.Errorf("copy: %v", got)
	}
	if got := CheckStaleKeyFile(dir, KeyFile, inDir, id); got != NoStaleKeyFile {
		t.Errorf("the named file itself: %v", got)
	}
	if err := os.WriteFile(inDir, other, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := CheckStaleKeyFile(dir, KeyFile, ext, id); got != StaleDifferentKey {
		t.Errorf("other key: %v", got)
	}
	if err := os.WriteFile(inDir, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := CheckStaleKeyFile(dir, KeyFile, ext, id); got != StaleDifferentKey {
		t.Errorf("junk: %v", got)
	}

	ck := codeKeyText()
	code, err := parseCodeKey(ck)
	if err != nil {
		t.Fatal(err)
	}
	cext := writeKeyFile(t, ck, 0o400)
	if err := os.WriteFile(filepath.Join(dir, CodeKeyFile), ck, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := CheckStaleKeyFile(dir, CodeKeyFile, cext, CodeKeyID(code)); got != StaleSameKey {
		t.Errorf("code copy: %v", got)
	}
	if got := CheckStaleKeyFile(dir, CodeKeyFile, cext, CodeKeyID(crypto.RandomBytes(crypto.CodeSecretLen))); got != StaleDifferentKey {
		t.Errorf("code other: %v", got)
	}
}
