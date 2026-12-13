package accounts_test

import (
	"os"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/model"
)

func defaultConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Load(config.MapLookup(map[string]string{
		"WARDEND_DOMAIN":   "http://localhost:8000",
		"WARDEND_DATA_DIR": t.TempDir(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func ip(v int) *int { return &v }

// The floor for PBKDF2 is the configured value (600000 by default), not the
// 100000 lower bound of the setting itself; Argon2id has fixed bounds.
func TestValidateKDFBounds(t *testing.T) {
	cfg := defaultConfig(t)
	if cfg.ClientKDFIter != 600_000 {
		t.Fatalf("default client KDF iterations %d", cfg.ClientKDFIter)
	}
	for _, c := range []struct {
		name  string
		k     accounts.KDF
		valid bool
		below bool
	}{
		{"pbkdf2 default", accounts.KDF{Type: model.KDFPBKDF2, Iterations: 600_000}, true, false},
		{"pbkdf2 one below", accounts.KDF{Type: model.KDFPBKDF2, Iterations: 599_999}, false, true},
		{"pbkdf2 100000", accounts.KDF{Type: model.KDFPBKDF2, Iterations: 100_000}, false, true},
		{"pbkdf2 max", accounts.KDF{Type: model.KDFPBKDF2, Iterations: 2_000_000}, true, false},
		{"pbkdf2 above max", accounts.KDF{Type: model.KDFPBKDF2, Iterations: 2_000_001}, false, false},
		{"argon2 minimum", accounts.KDF{Type: model.KDFArgon2id, Iterations: 2, Memory: ip(15), Parallelism: ip(1)}, true, false},
		{"argon2 iterations 1", accounts.KDF{Type: model.KDFArgon2id, Iterations: 1, Memory: ip(64), Parallelism: ip(4)}, false, true},
		{"argon2 memory 14", accounts.KDF{Type: model.KDFArgon2id, Iterations: 3, Memory: ip(14), Parallelism: ip(4)}, false, true},
		{"argon2 memory max", accounts.KDF{Type: model.KDFArgon2id, Iterations: 3, Memory: ip(1024), Parallelism: ip(16)}, true, false},
		{"argon2 memory above max", accounts.KDF{Type: model.KDFArgon2id, Iterations: 3, Memory: ip(1025), Parallelism: ip(4)}, false, false},
		{"argon2 parallelism 0", accounts.KDF{Type: model.KDFArgon2id, Iterations: 3, Memory: ip(64), Parallelism: ip(0)}, false, true},
		{"argon2 iterations above max", accounts.KDF{Type: model.KDFArgon2id, Iterations: 11, Memory: ip(64), Parallelism: ip(4)}, false, false},
		{"argon2 without memory", accounts.KDF{Type: model.KDFArgon2id, Iterations: 3, Parallelism: ip(4)}, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := accounts.ValidateKDF(cfg, c.k) == nil; got != c.valid {
				t.Errorf("ValidateKDF valid = %v, want %v", got, c.valid)
			}
			if got := accounts.KDFBelowMinimum(cfg, c.k); got != c.below {
				t.Errorf("KDFBelowMinimum = %v, want %v", got, c.below)
			}
		})
	}
}

// The documentation must not claim a lower floor than the code enforces.
func TestConfigurationDocStatesKDFFloor(t *testing.T) {
	b, err := os.ReadFile("../../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	var row string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "| `WARDEND_CLIENT_KDF_ITERATIONS`") {
			row = l
		}
	}
	if row == "" {
		t.Fatal("no WARDEND_CLIENT_KDF_ITERATIONS row")
	}
	for _, bad := range []string{"never below 100000"} {
		if strings.Contains(row, bad) {
			t.Errorf("doc understates the floor: %q", bad)
		}
	}
	for _, want := range []string{"is also the floor", "100000 to 2000000", "2 to 10 iterations", "15 to 1024 MiB", "parallelism 1 to 16"} {
		if !strings.Contains(row, want) {
			t.Errorf("doc row misses %q", want)
		}
	}
}
