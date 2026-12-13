package web

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func versionParts(t *testing.T, v string) [3]int {
	t.Helper()
	var out [3]int
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 {
		t.Fatalf("version %q is not year.month.patch", v)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			t.Fatalf("version %q: %v", v, err)
		}
		out[i] = n
	}
	return out
}

func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../../" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The version the server claims never exceeds the web vault the image ships,
// and the README names the vault the Dockerfile pins.
func TestCompatVersionNotNewerThanWebVault(t *testing.T) {
	m := regexp.MustCompile(`(?m)^ARG WEB_VAULT_VERSION=(v\d+\.\d+\.\d+)$`).FindStringSubmatch(readRepoFile(t, "Dockerfile"))
	if m == nil {
		t.Fatal("WEB_VAULT_VERSION not found in the Dockerfile")
	}
	vault, compat := versionParts(t, m[1]), versionParts(t, compatVersion)
	for i := range vault {
		if compat[i] < vault[i] {
			break
		}
		if compat[i] > vault[i] {
			t.Fatalf("compatVersion %s is newer than the bundled web vault %s", compatVersion, m[1])
		}
	}
	if !strings.Contains(readRepoFile(t, "README.md"), "The bundled web vault is "+m[1]+" ") {
		t.Errorf("README.md does not state the bundled web vault %s", m[1])
	}
}
