package identity

import (
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/config"
)

func TestUnknownKDFsAreValid(t *testing.T) {
	for _, iter := range []int{100_000, 600_000, 1_000_000, 2_000_000} {
		cfg := config.Default()
		cfg.ClientKDFIter = iter
		for i, k := range unknownKDFs(iter) {
			if err := accounts.ValidateKDF(cfg, k); err != nil {
				t.Errorf("iter %d entry %d (%+v): %v", iter, i, k, err)
			}
		}
	}
}

func TestThrottleSettings(t *testing.T) {
	load := func(env map[string]string) (throttleSettings, error) {
		return loadThrottleSettings(&config.Config{Lookup: config.MapLookup(env)})
	}
	s, err := load(nil)
	if err != nil {
		t.Fatal(err)
	}
	// Defaults: 5 + 5 per window, base 1m doubling to the 1h cap after six
	// windows, so long windows apply after 35 failures, well under 100.
	if s.threshold != 5 || s.base != time.Minute || s.max != time.Hour || s.reset != 24*time.Hour || s.maxEntries != 100_000 {
		t.Errorf("defaults %+v", s)
	}
	for _, bad := range []map[string]string{
		{"WARDEND_LOGIN_LOCKOUT_THRESHOLD": "101"},
		{"WARDEND_LOGIN_LOCKOUT_THRESHOLD": "2"},
		{"WARDEND_LOGIN_LOCKOUT_MAX": "48h"},
		{"WARDEND_LOGIN_LOCKOUT_BASE": "10m", "WARDEND_LOGIN_LOCKOUT_MAX": "5m"},
		{"WARDEND_LOGIN_LOCKOUT_MAX": "2h", "WARDEND_LOGIN_LOCKOUT_RESET": "1h"},
		{"WARDEND_LOGIN_LOCKOUT_MAX_ENTRIES": "10"},
	} {
		if _, err := load(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
