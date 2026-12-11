package push

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
)

// Default relay hosts (US region). The EU region uses
// https://api.bitwarden.eu and https://identity.bitwarden.eu, as vaultwarden
// documents; they are chosen by the operator, never guessed.
const (
	DefaultRelayURI    = "https://push.bitwarden.com"
	DefaultIdentityURI = "https://identity.bitwarden.com"
)

// Settings configure the push relay client. Only the first block comes from
// the environment (see SettingsFromEnv); the rest are tuning knobs and a
// test hook that exist for Go callers only.
type Settings struct {
	Enabled         bool
	InstallationID  string
	InstallationKey string // secret: never logged
	RelayURI        string
	IdentityURI     string

	// AllowLoopbackHTTP lets the two URIs be plain http on 127.0.0.1, [::1]
	// or localhost, for tests with httptest servers. Nothing reads it from
	// the environment or from config.
	AllowLoopbackHTTP bool

	Workers        int           // default 4
	QueueSize      int           // default 1024
	RequestTimeout time.Duration // per HTTP attempt, default 10s
	MaxAttempts    int           // attempts per job incl. the first, default 4
	Backoff        time.Duration // first retry delay, doubled each time, default 1s
	DrainTimeout   time.Duration // shutdown wait for queued jobs, default 10s
}

func (s *Settings) defaults() {
	if s.Workers <= 0 {
		s.Workers = 4
	}
	if s.QueueSize <= 0 {
		s.QueueSize = 1024
	}
	if s.RequestTimeout <= 0 {
		s.RequestTimeout = 10 * time.Second
	}
	if s.MaxAttempts <= 0 {
		s.MaxAttempts = 4
	}
	if s.Backoff <= 0 {
		s.Backoff = time.Second
	}
	if s.DrainTimeout <= 0 {
		s.DrainTimeout = 10 * time.Second
	}
}

// SettingsFromEnv reads WARDEND_PUSH_* through rd. Push is on when the
// installation id and key are both set (or WARDEND_PUSH_ENABLED=true) and
// off otherwise. Anything half-configured is an error, so a typo never
// silently turns push off or sends to the wrong place.
func SettingsFromEnv(rd *config.Reader) Settings {
	var s Settings
	s.InstallationID = rd.String("WARDEND_PUSH_INSTALLATION_ID", "")
	s.InstallationKey = rd.Secret("WARDEND_PUSH_INSTALLATION_KEY")
	s.RelayURI = rd.String("WARDEND_PUSH_RELAY_URI", DefaultRelayURI)
	s.IdentityURI = rd.String("WARDEND_PUSH_IDENTITY_URI", DefaultIdentityURI)

	explicit, set := false, false
	switch v := strings.ToLower(rd.String("WARDEND_PUSH_ENABLED", "")); v {
	case "":
	case "true", "1":
		explicit, set = true, true
	case "false", "0":
		set = true
	default:
		rd.Fail("WARDEND_PUSH_ENABLED", "must be true, false, 1 or 0")
	}
	haveID, haveKey := s.InstallationID != "", s.InstallationKey != ""
	switch {
	case set && !explicit:
		s.Enabled = false
	case explicit:
		s.Enabled = true
	default:
		s.Enabled = haveID && haveKey
		if haveID != haveKey {
			rd.Fail("WARDEND_PUSH_INSTALLATION_ID", "set both the installation id and key (WARDEND_PUSH_INSTALLATION_KEY[_FILE]) or neither")
		}
	}
	if s.Enabled {
		if err := s.Validate(); err != nil {
			rd.Fail("WARDEND_PUSH", "%v", err)
		}
	}
	return s
}

// Validate checks an enabled configuration and normalises the URIs (no
// trailing slash). It is called by SettingsFromEnv and Install.
func (s *Settings) Validate() error {
	var errs []error
	if !crypto.IsUUID(s.InstallationID) {
		errs = append(errs, errors.New("installation id must be a UUID (get it from https://bitwarden.com/host)"))
	}
	if err := checkKey(s.InstallationKey); err != nil {
		errs = append(errs, err)
	}
	var err error
	if s.RelayURI, err = normalizeURI(s.RelayURI, s.AllowLoopbackHTTP); err != nil {
		errs = append(errs, fmt.Errorf("relay uri: %w", err))
	}
	if s.IdentityURI, err = normalizeURI(s.IdentityURI, s.AllowLoopbackHTTP); err != nil {
		errs = append(errs, fmt.Errorf("identity uri: %w", err))
	}
	return errors.Join(errs...)
}

// checkKey never echoes the key into the error.
func checkKey(k string) error {
	if k == "" {
		return errors.New("installation key is empty")
	}
	if len(k) > 256 {
		return errors.New("installation key is too long")
	}
	for _, r := range k {
		if r <= ' ' || r >= 0x7f {
			return errors.New("installation key contains whitespace or non-ASCII characters")
		}
	}
	return nil
}

// normalizeURI accepts only a plain https origin (optionally with a path
// prefix): no credentials, query, fragment or escapes. The message never
// contains the value, as URIs may be pasted with credentials.
func normalizeURI(raw string, allowLoopbackHTTP bool) (string, error) {
	if raw == "" || len(raw) > 512 {
		return "", errors.New("must be set and at most 512 characters")
	}
	for _, r := range raw {
		if r <= ' ' || r >= 0x7f {
			return "", errors.New("contains whitespace or non-ASCII characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("is not a valid URL")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", errors.New("has no host")
	}
	if u.User != nil {
		return "", errors.New("must not contain credentials")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(raw, "?#") {
		return "", errors.New("must not contain a query or fragment")
	}
	if u.Opaque != "" || strings.Contains(u.EscapedPath(), "%") || strings.Contains(u.Path, "..") || strings.Contains(u.Path, "//") {
		return "", errors.New("has an invalid path")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowLoopbackHTTP || !isLoopbackHost(u.Hostname()) {
			return "", errors.New("must use https")
		}
	default:
		return "", errors.New("must use https")
	}
	return u.Scheme + "://" + u.Host + strings.TrimRight(u.Path, "/"), nil
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
