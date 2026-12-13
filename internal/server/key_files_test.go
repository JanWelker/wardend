package server_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/server"
	"github.com/JanWelker/wardend/internal/testutil"
)

const unchangedMsg = "server keys unchanged since the last start"

// secretDir copies the named files from src into a new directory as a
// mounted secret holds them: mode 0440, the directory read-only.
func secretDir(t *testing.T, src string, files ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, f)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o440); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o550); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	return dir
}

// newKeys returns a directory with a fresh rsa_key.pem and code.key.
func newKeys(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := auth.LoadOrCreateKey(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.LoadOrCreateCodeKey(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func useKeyFiles(dir string) func(*config.Config) {
	return func(c *config.Config) {
		c.RSAKeyFile = filepath.Join(dir, auth.KeyFile)
		c.CodeKeyFile = filepath.Join(dir, auth.CodeKeyFile)
	}
}

// The documented move of an existing installation: copy both key files
// into a secret, set the two settings, restart. Nobody is signed out, the
// log says the keys are unchanged and warns about the copies still in the
// data directory; once they are deleted, the next start is quiet and
// creates no new files there.
func TestMoveKeysToSecretKeepsSessions(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	sec := secretDir(t, srv.Config.DataDir, auth.KeyFile, auth.CodeKeyFile)

	srv2, logged := restartWith(t, srv, useKeyFiles(sec))
	moveTo(srv2, alice)
	if st := alice.GetJSON("/api/accounts/profile", nil); st != http.StatusOK {
		t.Errorf("access token after the move: %d", st)
	}
	if st, _ := alice.Refresh(); st != http.StatusOK {
		t.Errorf("refresh after the move: %d", st)
	}
	out := logged.String()
	if strings.Contains(out, signedOutMsg) || !strings.Contains(out, unchangedMsg) ||
		!strings.Contains(out, "signing_key="+filepath.Join(sec, auth.KeyFile)) {
		t.Errorf("move: want the unchanged line naming the secret, no sign-out:\n%s", out)
	}
	for _, s := range []string{"WARDEND_RSA_KEY_FILE is still in the data directory", "WARDEND_CODE_KEY_FILE is still in the data directory"} {
		if !strings.Contains(out, s) {
			t.Errorf("no warning about the copy left behind (%q):\n%s", s, out)
		}
	}

	for _, f := range []string{auth.KeyFile, auth.CodeKeyFile} {
		if err := os.Remove(filepath.Join(srv.Config.DataDir, f)); err != nil {
			t.Fatal(err)
		}
	}
	srv3, logged3 := restartWith(t, srv2, nil)
	moveTo(srv3, alice)
	if st, _ := alice.Refresh(); st != http.StatusOK {
		t.Errorf("refresh after deleting the copies: %d", st)
	}
	out = logged3.String()
	if strings.Contains(out, signedOutMsg) || !strings.Contains(out, unchangedMsg) || strings.Contains(out, "data directory;") ||
		strings.Contains(out, "KEY_FILE") {
		t.Errorf("start after deleting the copies:\n%s", out)
	}
	for _, f := range []string{auth.KeyFile, auth.CodeKeyFile} {
		if _, err := os.Lstat(filepath.Join(srv.Config.DataDir, f)); err == nil {
			t.Errorf("%s was created again in the data directory", f)
		}
	}
}

// A different key in the secret is a replaced key: every user is signed
// out, as when the file in the data directory is replaced. The old file
// left in the data directory is reported as stale and is not used.
func TestDifferentKeyFromSecretSignsEveryoneOut(t *testing.T) {
	for name, set := range map[string]func(dir string) func(*config.Config){
		"signing key": func(dir string) func(*config.Config) {
			return func(c *config.Config) { c.RSAKeyFile = filepath.Join(dir, auth.KeyFile) }
		},
		"code key": func(dir string) func(*config.Config) {
			return func(c *config.Config) { c.CodeKeyFile = filepath.Join(dir, auth.CodeKeyFile) }
		},
		"both": useKeyFiles,
	} {
		t.Run(name, func(t *testing.T) {
			srv := testutil.NewServer(t)
			alice := srv.NewUser("alice@example.com")
			sec := secretDir(t, newKeys(t), auth.KeyFile, auth.CodeKeyFile)
			srv2, logged := restartWith(t, srv, set(sec))
			moveTo(srv2, alice)
			if st, _ := alice.Refresh(); st == http.StatusOK {
				t.Error("refresh token survived a different key")
			}
			out := logged.String()
			if strings.Count(out, signedOutMsg) != 1 || !strings.Contains(out, "users=1") {
				t.Errorf("want one sign-out warning:\n%s", out)
			}
			if !strings.Contains(out, "differs from the one named by") {
				t.Errorf("no stale-file warning:\n%s", out)
			}
		})
	}
}

// startFresh starts a new server on an empty data directory with env.
func startFresh(t *testing.T, env map[string]string) (*server.Server, string, error) {
	t.Helper()
	data := t.TempDir()
	env["WARDEND_DOMAIN"] = "http://localhost:8000"
	env["WARDEND_DATA_DIR"] = data
	cfg, err := config.Load(config.MapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	s, err := server.New(context.Background(), cfg, server.Options{Log: slog.New(slog.NewTextHandler(&buf, nil))})
	if s != nil {
		t.Cleanup(func() { _ = s.Close() })
	}
	return s, data, err
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// Keys named by the settings are only read: the read-only secret
// directory stays as it is (no file created, no mode changed), and no key
// file appears in the data directory. Each setting works alone.
func TestKeyFilesAreOnlyRead(t *testing.T) {
	sec := secretDir(t, newKeys(t), auth.KeyFile, auth.CodeKeyFile)
	before := names(t, sec)
	if _, data, err := startFresh(t, map[string]string{
		"WARDEND_RSA_KEY_FILE":  filepath.Join(sec, auth.KeyFile),
		"WARDEND_CODE_KEY_FILE": filepath.Join(sec, auth.CodeKeyFile),
	}); err != nil {
		t.Fatal(err)
	} else {
		got := names(t, data)
		if slices.Contains(got, auth.KeyFile) || slices.Contains(got, auth.CodeKeyFile) {
			t.Errorf("key file written to the data directory: %v", got)
		}
	}
	if after := names(t, sec); !slices.Equal(before, after) {
		t.Errorf("secret directory changed: %v -> %v", before, after)
	}
	for _, f := range []string{auth.KeyFile, auth.CodeKeyFile} {
		st, err := os.Stat(filepath.Join(sec, f))
		if err != nil || st.Mode().Perm() != 0o440 {
			t.Errorf("%s: mode %v %v, want 0440 unchanged", f, st.Mode().Perm(), err)
		}
	}

	// Only the signing key from the secret: the code key is created in the
	// data directory as before.
	_, data, err := startFresh(t, map[string]string{"WARDEND_RSA_KEY_FILE": filepath.Join(sec, auth.KeyFile)})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(t, data); slices.Contains(got, auth.KeyFile) || !slices.Contains(got, auth.CodeKeyFile) {
		t.Errorf("signing key alone: data directory holds %v", got)
	}
}

// A missing or unusable key file refuses the start, naming the setting,
// instead of generating a key.
func TestKeyFileProblemsRefuseStart(t *testing.T) {
	sec := secretDir(t, newKeys(t), auth.KeyFile, auth.CodeKeyFile)
	missing := filepath.Join(t.TempDir(), "absent")
	for _, c := range []struct {
		env  map[string]string
		want []string
	}{
		{map[string]string{"WARDEND_RSA_KEY_FILE": missing}, []string{"WARDEND_RSA_KEY_FILE", "does not exist"}},
		{map[string]string{"WARDEND_CODE_KEY_FILE": missing}, []string{"WARDEND_CODE_KEY_FILE", "does not exist"}},
		// The two keys swapped: each file is malformed for the other setting.
		{map[string]string{"WARDEND_RSA_KEY_FILE": filepath.Join(sec, auth.CodeKeyFile)}, []string{"WARDEND_RSA_KEY_FILE", "no PEM block"}},
		{map[string]string{"WARDEND_CODE_KEY_FILE": filepath.Join(sec, auth.KeyFile)}, []string{"WARDEND_CODE_KEY_FILE", "not hex-encoded"}},
	} {
		_, data, err := startFresh(t, c.env)
		if err == nil {
			t.Errorf("%v: started", c.env)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%v: error %q lacks %q", c.env, err, w)
			}
		}
		if _, err := os.Lstat(missing); err == nil {
			t.Fatal("the missing key file was created")
		}
		for k, v := range c.env {
			if k == "WARDEND_RSA_KEY_FILE" && slices.Contains(names(t, data), auth.KeyFile) {
				t.Errorf("%s=%s: a signing key was generated in the data directory", k, v)
			}
		}
	}
}
