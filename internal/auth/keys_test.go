package auth

import (
	"bytes"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// keyLoaders runs each test for both key files.
var keyLoaders = []struct {
	file string
	load func(dir string, o KeyOptions) error
}{
	{KeyFile, func(dir string, o KeyOptions) error { _, err := LoadOrCreateKeyWith(dir, o); return err }},
	{CodeKeyFile, func(dir string, o KeyOptions) error { _, err := LoadOrCreateCodeKeyWith(dir, o); return err }},
}

func mode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

// A key file of the server's own user with group or other bits (a
// Kubernetes fsGroup ownership change leaves 0660) is tightened to 0600 with
// a warning, and the key loads: the server keeps starting in an image where
// nobody can run chmod.
func TestKeyFileWithLooseModeIsTightened(t *testing.T) {
	for _, kl := range keyLoaders {
		for _, loose := range []fs.FileMode{0o660, 0o640, 0o644, 0o604} {
			dir := t.TempDir()
			if err := kl.load(dir, KeyOptions{}); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, kl.file)
			if err := os.Chmod(path, loose); err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			if err := kl.load(dir, KeyOptions{Log: slog.New(slog.NewTextHandler(&buf, nil))}); err != nil {
				t.Fatalf("%s with mode %o: %v", kl.file, loose, err)
			}
			if m := mode(t, path); m != 0o600 {
				t.Errorf("%s with mode %o: now %o, want 600", kl.file, loose, m)
			}
			if out := buf.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "mode is now 0600") {
				t.Errorf("%s: no warning about the tightened mode: %q", kl.file, out)
			}
		}
	}
}

// When the mode cannot be changed (the file belongs to another user, the
// volume is read-only), the start is refused and the message names the fix.
func TestKeyFileWithLooseModeThatCannotChangeIsRefused(t *testing.T) {
	for _, kl := range keyLoaders {
		for _, cause := range []error{syscall.EPERM, syscall.EROFS} {
			dir := t.TempDir()
			if err := kl.load(dir, KeyOptions{}); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, kl.file)
			if err := os.Chmod(path, 0o660); err != nil {
				t.Fatal(err)
			}
			o := KeyOptions{chmod: func(*os.File, fs.FileMode) error { return cause }}
			err := kl.load(dir, o)
			if err == nil {
				t.Fatalf("%s: loose mode accepted although it could not be changed (%v)", kl.file, cause)
			}
			if !errors.Is(err, cause) || !strings.Contains(err.Error(), "chmod 600") || !strings.Contains(err.Error(), "owned by the user the server runs as") {
				t.Errorf("%s: error does not name the cause and the fix: %v", kl.file, err)
			}
			if m := mode(t, path); m != 0o660 {
				t.Errorf("%s: mode changed to %o", kl.file, m)
			}
		}
	}
}

// A symbolic link to a loose key file is refused as before: the server does
// not change the mode of a file elsewhere that may be shared.
func TestKeyFileSymlinkWithLooseModeIsRefused(t *testing.T) {
	for _, kl := range keyLoaders {
		src, dir := t.TempDir(), t.TempDir()
		if err := kl.load(src, KeyOptions{}); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(src, kl.file)
		if err := os.Chmod(target, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, kl.file)); err != nil {
			t.Fatal(err)
		}
		err := kl.load(dir, KeyOptions{})
		if err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("%s: symbolic link to a loose key file: %v", kl.file, err)
		}
		if m := mode(t, target); m != 0o640 {
			t.Errorf("%s: link target changed to %o", kl.file, m)
		}
	}
}

// BeforeCreate runs before a missing key file is created and only then; its
// error stops the start before the file exists.
func TestKeyBeforeCreate(t *testing.T) {
	for _, kl := range keyLoaders {
		dir := t.TempDir()
		path := filepath.Join(dir, kl.file)
		boom := errors.New("boom")
		o := KeyOptions{BeforeCreate: func(file string) error {
			if file != kl.file {
				t.Errorf("BeforeCreate(%q), want %q", file, kl.file)
			}
			if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s exists before BeforeCreate returned: %v", kl.file, err)
			}
			return boom
		}}
		if err := kl.load(dir, o); !errors.Is(err, boom) {
			t.Fatalf("%s: %v, want the BeforeCreate error", kl.file, err)
		}
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s created although BeforeCreate failed: %v", kl.file, err)
		}
		calls := 0
		o.BeforeCreate = func(string) error { calls++; return nil }
		if err := kl.load(dir, o); err != nil || calls != 1 {
			t.Fatalf("%s: create: %v, %d calls", kl.file, err, calls)
		}
		if err := kl.load(dir, o); err != nil || calls != 1 {
			t.Fatalf("%s: BeforeCreate ran for an existing file: %v, %d calls", kl.file, err, calls)
		}
	}
}

func TestKeyIDs(t *testing.T) {
	dir := t.TempDir()
	k, err := LoadOrCreateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	ck, err := LoadOrCreateCodeKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	id1, err := SigningKeyID(k)
	if err != nil || len(id1) != 64 {
		t.Fatalf("SigningKeyID: %q %v", id1, err)
	}
	k2, _ := LoadOrCreateKey(t.TempDir())
	if id2, _ := SigningKeyID(k2); id2 == id1 {
		t.Error("two signing keys share an id")
	}
	c1 := CodeKeyID(ck)
	ck2, _ := LoadOrCreateCodeKey(t.TempDir())
	if len(c1) != 64 || c1 == CodeKeyID(ck2) || c1 != CodeKeyID(ck) {
		t.Errorf("CodeKeyID: %q", c1)
	}
}
