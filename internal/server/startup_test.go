package server

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/config"
)

func loadCfg(t *testing.T, env map[string]string) *config.Config {
	t.Helper()
	cfg, err := config.Load(config.MapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// Modules register in a fixed order: notify, push and mail first because
// they replace the notifier and mailer other modules capture, web last
// because it owns the least specific pattern "GET /".
func TestModuleRegistrationOrder(t *testing.T) {
	want := []string{"notify", "push", "mail", "identity", "sso", "accounts", "vault", "sends",
		"orgs", "twofactor", "emergency", "admin", "icons", "web"}
	if got := ModuleNames(); !slices.Equal(got, want) {
		t.Fatalf("module order = %v, want %v", got, want)
	}
}

// The http.Server carries the configured limits that bound slow and
// oversized clients, and no write timeout (websockets, large downloads).
func TestHTTPServerUsesConfiguredLimits(t *testing.T) {
	cfg := loadCfg(t, map[string]string{
		"WARDEND_DOMAIN":                   "http://localhost:8000",
		"WARDEND_DATA_DIR":                 t.TempDir(),
		"WARDEND_LISTEN_ADDR":              "127.0.0.1:9123",
		"WARDEND_HTTP_READ_HEADER_TIMEOUT": "7s",
		"WARDEND_HTTP_READ_TIMEOUT":        "93s",
		"WARDEND_HTTP_IDLE_TIMEOUT":        "41s",
		"WARDEND_HTTP_MAX_HEADER_BYTES":    "8192",
	})
	s, err := New(context.Background(), cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	hs := s.HTTPServer()
	if hs.Addr != "127.0.0.1:9123" || hs.ReadHeaderTimeout != 7*time.Second || hs.ReadTimeout != 93*time.Second ||
		hs.IdleTimeout != 41*time.Second || hs.MaxHeaderBytes != 8192 {
		t.Fatalf("limits not applied: %+v", hs)
	}
	if hs.WriteTimeout != 0 {
		t.Fatalf("WriteTimeout %v would cut websockets and downloads", hs.WriteTimeout)
	}
	if hs.Handler == nil {
		t.Fatal("no handler")
	}
}

// Start-up refuses a data directory it cannot use, and a signing key that
// other local users can read (anyone who reads it can mint tokens), instead
// of coming up with a weaker state.
func TestNewRefusesUnusableDataDir(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := New(context.Background(), loadCfg(t, map[string]string{
		"WARDEND_DOMAIN": "http://localhost:8000", "WARDEND_DATA_DIR": file,
	}), Options{}); err == nil {
		s.Close()
		t.Fatal("data directory that is a file accepted")
	} else if !strings.Contains(err.Error(), "data dir") {
		t.Fatalf("error does not name the data dir: %v", err)
	}

	data := t.TempDir()
	first, err := New(context.Background(), loadCfg(t, map[string]string{
		"WARDEND_DOMAIN": "http://localhost:8000", "WARDEND_DATA_DIR": data,
	}), Options{})
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	// A world-readable key file of the server's own user is tightened to
	// 0600 (auth.readKeyFile) and the server starts.
	keyPath := filepath.Join(data, auth.KeyFile)
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	second, err := New(context.Background(), loadCfg(t, map[string]string{
		"WARDEND_DOMAIN": "http://localhost:8000", "WARDEND_DATA_DIR": data,
	}), Options{})
	if err != nil {
		t.Fatalf("world-readable signing key of the server's own user: %v", err)
	}
	second.Close()
	if st, err := os.Stat(keyPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("signing key mode not tightened: %v %v", st.Mode(), err)
	}
	// One it may not change is refused, naming the file: here a symbolic
	// link to a world-readable key.
	elsewhere := filepath.Join(t.TempDir(), auth.KeyFile)
	if err := os.Rename(keyPath, elsewhere); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(elsewhere, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, keyPath); err != nil {
		t.Fatal(err)
	}
	if s, err := New(context.Background(), loadCfg(t, map[string]string{
		"WARDEND_DOMAIN": "http://localhost:8000", "WARDEND_DATA_DIR": data,
	}), Options{}); err == nil {
		s.Close()
		t.Fatal("symbolic link to a world-readable signing key accepted")
	} else if !strings.Contains(err.Error(), auth.KeyFile) {
		t.Fatalf("error does not name the key file: %v", err)
	}
}
