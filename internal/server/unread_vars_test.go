package server

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
)

var varName = regexp.MustCompile(`"(WARDEND_[A-Z0-9_]+)"`)

// sourceVarNames returns every WARDEND_ name written as a string literal in
// the server's non-test Go files.
func sourceVarNames(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, root := range []string{"../../internal", "../../cmd/wardend"} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") ||
				strings.Contains(p, "testutil") || strings.Contains(p, "dbtest") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range varName.FindAllSubmatch(b, -1) {
				seen[string(m[1])] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// The variables the Helm chart sets itself (its reserved names, and the
	// _FILE form of the secrets it mounts) must be known too, or every
	// chart installation would warn.
	chart, err := filepath.Glob("../../charts/wardend/templates/*")
	if err != nil {
		t.Fatal(err)
	}
	bare := regexp.MustCompile(`WARDEND_[A-Z0-9_]*[A-Z0-9]`)
	for _, p := range chart {
		b, err := os.ReadFile(p)
		if err != nil {
			continue // a directory (tests/)
		}
		for _, m := range bare.FindAll(b, -1) {
			seen[string(m)] = true
		}
	}
	var out []string
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// notVariables are WARDEND_ strings in the source that are not settings.
var notVariables = map[string]bool{
	"WARDEND_PUSH":              true, // label of a combined push settings error
	"WARDEND_SSO_PENDING":       true, // cookie name
	"WARDEND_TEST_DATABASE_URL": true, // read by the test suite only
}

// The known-variable list is the set of lookups the code makes, so it
// cannot fall behind the code. This guards that every variable name in the
// source is in fact looked up at startup: a module that reads a setting
// lazily (after startup) would make UnreadVars warn about a variable that
// works. The second configuration turns on mail, whose module reads its
// settings only then (setting them without WARDEND_SMTP_HOST has no
// effect, so the warning is right).
func TestEveryVariableReadAtStartup(t *testing.T) {
	read := map[string]bool{}
	for _, env := range []map[string]string{
		{"WARDEND_DOMAIN": "http://localhost:8000"},
		{"WARDEND_DOMAIN": "http://localhost:8000", "WARDEND_SMTP_HOST": "smtp.invalid", "WARDEND_SMTP_FROM": "w@example.com"},
	} {
		env["WARDEND_DATA_DIR"] = t.TempDir()
		cfg, err := config.Load(config.MapLookup(env))
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(context.Background(), cfg, Options{})
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		for _, n := range sourceVarNames(t) {
			if cfg.WasRead(n) {
				read[n] = true
			}
		}
	}
	var missing []string
	for _, n := range sourceVarNames(t) {
		if !read[n] && !notVariables[n] && !strings.HasSuffix(n, "_") { // "..._" is a prefix of computed names
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("not looked up at startup (read them in Register): %v", missing)
	}
}
