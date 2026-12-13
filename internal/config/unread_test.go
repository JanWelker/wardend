package config

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// A misspelled variable is reported; read ones, the _FILE form of a secret
// and names of other programs are not.
func TestUnreadVars(t *testing.T) {
	for _, kv := range os.Environ() { // start from a clean WARDEND_ environment
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "WARDEND_") {
			t.Setenv(name, "")
			os.Unsetenv(name)
		}
	}
	t.Setenv("WARDEND_DOMAIN", "http://localhost:8000")
	t.Setenv("WARDEND_DATA_DIR", t.TempDir())
	t.Setenv("WARDEND_SIGNUP_ALLOWED", "true") // missing S
	t.Setenv("WARDEND_FOO", "1")
	t.Setenv("WARDEND_TEST_DATABASE_URL", "postgres://x")
	secret := t.TempDir() + "/token"
	if err := os.WriteFile(secret, []byte("$argon2id$v=19$m=65540,t=3,p=4$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WARDEND_ADMIN_TOKEN_FILE", secret)
	// The key file settings are paths, read at load (server.New opens them).
	t.Setenv("WARDEND_RSA_KEY_FILE", "/run/secrets/wardend-keys/rsa_key.pem")
	t.Setenv("WARDEND_CODE_KEY_FILE", "/run/secrets/wardend-keys/code.key")
	c, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := c.UnreadVars(), []string{"WARDEND_FOO", "WARDEND_SIGNUP_ALLOWED"}; !slices.Equal(got, want) {
		t.Fatalf("unread %v, want %v", got, want)
	}
	// A config from another source than the environment reports nothing.
	m, err := Load(MapLookup(map[string]string{"WARDEND_DOMAIN": "http://localhost:8000"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.UnreadVars(); got != nil {
		t.Fatalf("map config: %v", got)
	}
}
