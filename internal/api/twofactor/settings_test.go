package twofactor

import (
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
)

func TestLoadSettingsLockout(t *testing.T) {
	load := func(env map[string]string) (settings, error) {
		return loadSettings(&config.Config{Lookup: config.MapLookup(env)})
	}
	s, err := load(nil)
	if err != nil || s.lockoutThreshold != 5 || s.lockoutBase != 15*time.Minute || s.lockoutMax != 24*time.Hour {
		t.Fatalf("defaults: %+v %v", s, err)
	}
	s, err = load(map[string]string{
		"WARDEND_TWO_FACTOR_LOCKOUT_THRESHOLD": "3",
		"WARDEND_TWO_FACTOR_LOCKOUT_BASE":      "1m",
		"WARDEND_TWO_FACTOR_LOCKOUT_MAX":       "1m",
	})
	if err != nil || s.lockoutThreshold != 3 || s.lockoutBase != time.Minute || s.lockoutMax != time.Minute {
		t.Fatalf("custom: %+v %v", s, err)
	}
	bad := []map[string]string{
		{"WARDEND_TWO_FACTOR_LOCKOUT_THRESHOLD": "2"},
		{"WARDEND_TWO_FACTOR_LOCKOUT_THRESHOLD": "0"},
		{"WARDEND_TWO_FACTOR_LOCKOUT_THRESHOLD": "-1"},
		{"WARDEND_TWO_FACTOR_LOCKOUT_THRESHOLD": "five"},
		{"WARDEND_TWO_FACTOR_LOCKOUT_BASE": "30s"},
		{"WARDEND_TWO_FACTOR_LOCKOUT_BASE": "15"},
		{"WARDEND_TWO_FACTOR_LOCKOUT_BASE": "-5m"},
		{"WARDEND_TWO_FACTOR_LOCKOUT_MAX": "30s"},
		{"WARDEND_TWO_FACTOR_LOCKOUT_MAX": "soon"},
		{"WARDEND_TWO_FACTOR_LOCKOUT_MAX": "10m"}, // below the default base of 15m
		{"WARDEND_TWO_FACTOR_LOCKOUT_BASE": "2h", "WARDEND_TWO_FACTOR_LOCKOUT_MAX": "1h"},
	}
	for _, env := range bad {
		if _, err := load(env); err == nil {
			t.Errorf("%v accepted", env)
		}
	}
}
