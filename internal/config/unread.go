package config

import (
	"os"
	"sort"
	"strings"
	"sync"
)

// The list of known variables is not written down anywhere: it is every
// name the code looked up while it started. Config.Lookup records each
// lookup, the core settings in Load and each module's own settings in its
// Register, including computed names (WARDEND_RATELIMIT_<KIND>_...) and the
// <NAME>_FILE form of every secret. A WARDEND_* variable that is set but
// was never looked up is most likely misspelled (WARDEND_SIGNUP_ALLOWED)
// and silently leaves a setting at its default.
//
// Such a variable is reported, not refused: refusing would stop existing
// installations that carry a harmless leftover after an upgrade, and
// variables a module reads only in some configurations would stop a start
// that works today.

type lookupRecorder struct {
	next LookupFunc
	mu   sync.Mutex
	seen map[string]bool
}

func (l *lookupRecorder) lookup(key string) (string, bool) {
	l.mu.Lock()
	l.seen[key] = true
	l.mu.Unlock()
	return l.next(key)
}

// notServerVars are WARDEND_ names that other programs read, not the server.
var notServerVars = map[string]bool{
	"WARDEND_TEST_DATABASE_URL": true, // the test suite's PostgreSQL
}

// WasRead reports whether name has been looked up through c.Lookup.
func (c *Config) WasRead(name string) bool {
	if c.reads == nil {
		return false
	}
	c.reads.mu.Lock()
	defer c.reads.mu.Unlock()
	return c.reads.seen[name]
}

// UnreadVars returns, sorted, the WARDEND_* variables set in the process
// environment that nothing has looked up so far. Call it after every module
// has registered. It returns nothing for a Config loaded from another
// source than the environment (tests).
func (c *Config) UnreadVars() []string {
	if c.reads == nil || !c.fromEnv {
		return nil
	}
	c.reads.mu.Lock()
	defer c.reads.mu.Unlock()
	var out []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "WARDEND_") && !c.reads.seen[name] && !notServerVars[name] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}
