// Package config loads wardend's settings from WARDEND_* environment variables.
//
// Loading is strict: an unknown value, an out-of-range number or an unsafe
// combination is an error and the server refuses to start.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Defaults that tests and other packages refer to.
const (
	DefaultPasswordIterations = 600_000   // server-side PBKDF2 rounds over the client hash
	DefaultClientKDFIter      = 600_000   // client PBKDF2 rounds for new accounts and unknown emails
	MinClientKDFIter          = 100_000   // lowest PBKDF2 iteration count a client may choose
	MaxClientKDFIter          = 2_000_000 // highest one: ValidateKDF refuses more, so a default above it would refuse every registration
)

// SMTP holds outbound mail settings. Mail is enabled when Host and From are set.
type SMTP struct {
	Host     string
	Port     int
	Security string // "starttls", "force_tls" or "off"
	From     string
	FromName string
	Username string
	Password string
	Timeout  time.Duration
	// HelloName is the name sent in EHLO; empty uses the domain host.
	HelloName string
}

// RateLimit is a token bucket: Burst requests at once, refilled at PerMinute.
type RateLimit struct {
	PerMinute float64
	Burst     int
}

// Config is the complete server configuration.
type Config struct {
	// Lookup is the environment the config was read from. Feature modules read
	// their own settings through config.NewReader(cfg.Lookup).
	Lookup LookupFunc
	// reads records every name looked up through Lookup (UnreadVars).
	reads   *lookupRecorder
	fromEnv bool

	// Version and Commit identify the build. They are not read from the
	// environment; cmd/wardend sets them from -ldflags before server.New.
	Version string
	Commit  string

	DataDir    string
	ListenAddr string

	// RSAKeyFile and CodeKeyFile name the signing key and the code key
	// outside the data directory (WARDEND_RSA_KEY_FILE,
	// WARDEND_CODE_KEY_FILE), typically a mounted secret. Empty keeps the
	// key in DataDir, created at the first start. A named file is only
	// read (auth.LoadKeyFrom); each setting is independent of the other.
	RSAKeyFile  string
	CodeKeyFile string

	// Database: empty DatabaseURL is SQLite in DataDir; a postgres:// or
	// postgresql:// URL selects PostgreSQL. The URL holds the password:
	// never log or show it.
	DatabaseURL string
	// Pool of the PostgreSQL connections (SQLite keeps its own settings).
	DatabaseMaxOpenConns    int
	DatabaseMaxIdleConns    int
	DatabaseConnMaxLifetime time.Duration
	// DatabaseStartupTimeout is how long startup waits for PostgreSQL to
	// accept connections.
	DatabaseStartupTimeout time.Duration
	// DatabaseIgnoreSQLite lets PostgreSQL start empty although the data
	// directory holds a SQLite database with accounts (see server.openDB).
	DatabaseIgnoreSQLite bool

	// Domain is the public base URL, e.g. https://vault.example.com or
	// https://example.com/vault. DomainOrigin is scheme://host[:port] and
	// DomainPath the path prefix without trailing slash ("" at the root).
	Domain       string
	DomainURL    *url.URL
	DomainOrigin string
	DomainPath   string

	LogLevel string // debug, info, warn, error

	SignupsAllowed         bool
	SignupsVerify          bool
	SignupsDomainsAllowed  []string // lowercase domains; non-empty allows signups only for these
	InvitationsAllowed     bool
	InvitationOrgName      string
	EmergencyAccessAllowed bool
	SendsAllowed           bool
	EmailChangeAllowed     bool
	PasswordHintsAllowed   bool
	// ShowPasswordHint returns the hint in the API response when mail is off.
	// Off by default: it hands the hint to anyone who knows the email.
	ShowPasswordHint bool
	// OrgCreationUsers: "all", "none" or a list of lowercase emails.
	OrgCreationUsers []string

	// AdminToken is an Argon2id PHC string ("$argon2id$v=19$m=...,t=...,p=...$salt$hash").
	// Empty disables the admin panel. Plain-text tokens are rejected.
	AdminToken           string
	AdminSessionLifetime time.Duration

	SMTP               SMTP
	RequireDeviceEmail bool

	PasswordIterations int
	ClientKDFIter      int

	MaxJSONBody         int64 // bytes, for every JSON/form request body
	MaxAttachmentSize   int64 // bytes per attachment
	MaxSendFileSize     int64 // bytes per file send
	UserAttachmentLimit int64 // total bytes per user, 0 = unlimited
	UserSendLimit       int64 // total bytes per user, 0 = unlimited

	LoginRateLimit RateLimit // per IP, and failures per (account, IP), on /identity/connect/token
	// LoginAccountRateLimit caps failed logins per account across all IPs: a
	// brute-force backstop, much larger than LoginRateLimit so a few
	// attacker addresses cannot lock the owner out.
	LoginAccountRateLimit RateLimit
	UnauthRateLimit       RateLimit // per IP on prelogin, registration, password hint, ...
	AdminRateLimit        RateLimit // per IP on admin login
	TwoFactorRateLimit    RateLimit // per IP on 2FA verification and code mails
	RateLimitMaxKeys      int       // bound on tracked keys per limiter
	// MailPerRecipientPerHour caps mails of one unauthenticated kind
	// (registration verification, delete-recover, password hint) to one
	// address; MailUnauthPerHour caps all of them together.
	MailPerRecipientPerHour int
	MailUnauthPerHour       int
	// UnauthHashConcurrency bounds how many master password hashes requests
	// without an access token (login, registration, 2FA recovery) run at
	// once; 0 means the number of CPUs (GOMAXPROCS).
	UnauthHashConcurrency int

	// TrustedProxies are the peers whose ClientIPHeader is believed. Empty
	// means the TCP peer address is always the client IP.
	TrustedProxies []netip.Prefix
	ClientIPHeader string

	IconService      string // "internal" or "none"
	IconCacheTTL     time.Duration
	IconCacheNegTTL  time.Duration
	IconFetchTimeout time.Duration

	WebVaultEnabled bool
	WebVaultDir     string
	// Extra CSP sources, space separated, validated to contain no ';'.
	AllowedIframeAncestors string
	AllowedConnectSrc      string

	AccessTokenLifetime        time.Duration
	RefreshTokenLifetime       time.Duration
	MobileRefreshTokenLifetime time.Duration
	// RefreshChainLifetime is the absolute lifetime of a refresh token chain:
	// however often it is refreshed, the device logs in again after it.
	RefreshChainLifetime      time.Duration
	TwoFactorRememberLifetime time.Duration
	InvitationLifetime        time.Duration
	EmailTokenLifetime        time.Duration // verify-email, delete-account, change-email codes
	Disable2FARemember        bool

	HTTPReadHeaderTimeout time.Duration
	HTTPReadTimeout       time.Duration
	// HTTPBodyReadTimeout bounds reading a JSON or form body (httpx.BodyReadTimeout);
	// streamed uploads keep HTTPReadTimeout.
	HTTPBodyReadTimeout time.Duration
	// HTTPWriteProgressTimeout ends a response when the client takes no data for this
	// long (httpx.WriteProgressTimeout); it is not a cap on the whole response.
	HTTPWriteProgressTimeout time.Duration
	HTTPIdleTimeout          time.Duration
	HTTPMaxHeaderBytes       int
	// HTTPMaxConnections caps open client connections (websockets
	// included); 0 means no cap. A few more are accepted for health checks
	// only (server.LimitListener).
	HTTPMaxConnections int
	// HTTPShutdownTimeout bounds the drain of in-flight requests at shutdown;
	// jobs, the mail queue and the database have their own budgets after it.
	HTTPShutdownTimeout time.Duration

	// SSO is OpenID Connect single sign-on (config/sso.go).
	SSO SSO
}

// MailEnabled reports whether SMTP is configured.
func (c *Config) MailEnabled() bool { return c.SMTP.Host != "" && c.SMTP.From != "" }

// IsHTTPS reports whether the public URL uses https.
func (c *Config) IsHTTPS() bool { return c.DomainURL != nil && c.DomainURL.Scheme == "https" }

// SignupAllowedFor reports whether open signup is allowed for email, honouring
// the domain allow-list. Invitations are checked separately.
func (c *Config) SignupAllowedFor(email string) bool {
	if len(c.SignupsDomainsAllowed) > 0 {
		// Exactly one '@': "a@evil.com@example.com" must not pass as example.com
		// even if a caller forgot to validate the address first.
		at := strings.IndexByte(email, '@')
		if at < 0 || strings.Count(email, "@") != 1 {
			return false
		}
		dom := strings.ToLower(email[at+1:])
		for _, d := range c.SignupsDomainsAllowed {
			if d == dom {
				return true
			}
		}
		return false
	}
	return c.SignupsAllowed
}

// CanCreateOrg reports whether the user with email may create organizations.
func (c *Config) CanCreateOrg(email string) bool {
	if len(c.OrgCreationUsers) == 1 {
		switch c.OrgCreationUsers[0] {
		case "all":
			return true
		case "none":
			return false
		}
	}
	email = strings.ToLower(email)
	for _, e := range c.OrgCreationUsers {
		if e == email {
			return true
		}
	}
	return false
}

// Default returns the configuration with every default applied and no
// environment read. Tests start from it and adjust fields.
func Default() *Config {
	c, err := Load(MapLookup(map[string]string{"WARDEND_DOMAIN": "http://localhost:8000"}))
	if err != nil {
		panic(fmt.Sprintf("config defaults invalid: %v", err))
	}
	return c
}

// Load reads and validates the configuration.
func Load(lookup LookupFunc) (*Config, error) {
	fromEnv := lookup == nil
	if lookup == nil {
		lookup = os.LookupEnv
	}
	rec := &lookupRecorder{next: lookup, seen: map[string]bool{}}
	lookup = rec.lookup
	r := NewReader(lookup)
	const day = 24 * time.Hour
	const mib = 1 << 20

	c := &Config{Lookup: lookup, reads: rec, fromEnv: fromEnv}
	c.DataDir = r.String("WARDEND_DATA_DIR", "data")
	c.ListenAddr = r.String("WARDEND_LISTEN_ADDR", "127.0.0.1:8000")
	c.RSAKeyFile = r.String("WARDEND_RSA_KEY_FILE", "")
	c.CodeKeyFile = r.String("WARDEND_CODE_KEY_FILE", "")
	c.DatabaseURL = strings.TrimSpace(r.Secret("WARDEND_DATABASE_URL"))
	c.DatabaseMaxOpenConns = r.Int("WARDEND_DATABASE_MAX_OPEN_CONNS", 10, 2, 1000)
	c.DatabaseMaxIdleConns = r.Int("WARDEND_DATABASE_MAX_IDLE_CONNS", 5, 0, 1000)
	c.DatabaseConnMaxLifetime = r.Duration("WARDEND_DATABASE_CONN_MAX_LIFETIME", 30*time.Minute, 0, 24*time.Hour)
	c.DatabaseStartupTimeout = r.Duration("WARDEND_DATABASE_STARTUP_TIMEOUT", 2*time.Minute, 0, time.Hour)
	c.DatabaseIgnoreSQLite = r.Bool("WARDEND_DATABASE_IGNORE_SQLITE", false)
	c.Domain = r.String("WARDEND_DOMAIN", "")
	c.LogLevel = r.Enum("WARDEND_LOG_LEVEL", "info", "debug", "info", "warn", "error")

	c.SignupsAllowed = r.Bool("WARDEND_SIGNUPS_ALLOWED", false)
	c.SignupsVerify = r.Bool("WARDEND_SIGNUPS_VERIFY", false)
	for _, d := range r.List("WARDEND_SIGNUPS_DOMAINS_ALLOWED") {
		c.SignupsDomainsAllowed = append(c.SignupsDomainsAllowed, strings.ToLower(d))
	}
	c.InvitationsAllowed = r.Bool("WARDEND_INVITATIONS_ALLOWED", true)
	c.InvitationOrgName = r.String("WARDEND_INVITATION_ORG_NAME", "wardend")
	c.EmergencyAccessAllowed = r.Bool("WARDEND_EMERGENCY_ACCESS_ALLOWED", true)
	c.SendsAllowed = r.Bool("WARDEND_SENDS_ALLOWED", true)
	c.EmailChangeAllowed = r.Bool("WARDEND_EMAIL_CHANGE_ALLOWED", true)
	c.PasswordHintsAllowed = r.Bool("WARDEND_PASSWORD_HINTS_ALLOWED", true)
	c.ShowPasswordHint = r.Bool("WARDEND_SHOW_PASSWORD_HINT", false)
	c.OrgCreationUsers = r.List("WARDEND_ORG_CREATION_USERS")
	if len(c.OrgCreationUsers) == 0 {
		c.OrgCreationUsers = []string{"all"}
	}
	for i, e := range c.OrgCreationUsers {
		c.OrgCreationUsers[i] = strings.ToLower(e)
	}

	c.AdminToken = r.Secret("WARDEND_ADMIN_TOKEN")
	c.AdminSessionLifetime = r.Duration("WARDEND_ADMIN_SESSION_LIFETIME", 20*time.Minute, time.Minute, 24*time.Hour)

	c.SMTP = SMTP{
		Host:      r.String("WARDEND_SMTP_HOST", ""),
		Security:  r.Enum("WARDEND_SMTP_SECURITY", "starttls", "starttls", "force_tls", "off"),
		From:      r.String("WARDEND_SMTP_FROM", ""),
		FromName:  r.String("WARDEND_SMTP_FROM_NAME", "wardend"),
		Username:  r.String("WARDEND_SMTP_USERNAME", ""),
		Password:  r.Secret("WARDEND_SMTP_PASSWORD"),
		Timeout:   r.Duration("WARDEND_SMTP_TIMEOUT", 15*time.Second, time.Second, 5*time.Minute),
		HelloName: r.String("WARDEND_SMTP_HELLO_NAME", ""),
	}
	defPort := 587
	switch c.SMTP.Security {
	case "force_tls":
		defPort = 465
	case "off":
		defPort = 25
	}
	c.SMTP.Port = r.Int("WARDEND_SMTP_PORT", defPort, 1, 65535)
	c.RequireDeviceEmail = r.Bool("WARDEND_REQUIRE_DEVICE_EMAIL", false)

	c.PasswordIterations = r.Int("WARDEND_PASSWORD_ITERATIONS", DefaultPasswordIterations, 100_000, 10_000_000)
	c.ClientKDFIter = r.Int("WARDEND_CLIENT_KDF_ITERATIONS", DefaultClientKDFIter, MinClientKDFIter, MaxClientKDFIter)

	c.MaxJSONBody = r.Int64("WARDEND_MAX_JSON_BODY", 4*mib, 64<<10, 512*mib)
	c.MaxAttachmentSize = r.Int64("WARDEND_MAX_ATTACHMENT_SIZE", 100*mib, 1, 1<<40)
	c.MaxSendFileSize = r.Int64("WARDEND_MAX_SEND_FILE_SIZE", 100*mib, 1, 1<<40)
	c.UserAttachmentLimit = r.Int64("WARDEND_USER_ATTACHMENT_LIMIT", 0, 0, 1<<50)
	c.UserSendLimit = r.Int64("WARDEND_USER_SEND_LIMIT", 0, 0, 1<<50)

	rl := func(name string, perMin, burst int) RateLimit {
		return RateLimit{
			PerMinute: float64(r.Int("WARDEND_RATELIMIT_"+name+"_PER_MINUTE", perMin, 1, 1_000_000)),
			Burst:     r.Int("WARDEND_RATELIMIT_"+name+"_BURST", burst, 1, 1_000_000),
		}
	}
	c.LoginRateLimit = rl("LOGIN", 10, 10)
	c.LoginAccountRateLimit = rl("LOGIN_ACCOUNT", 300, 300)
	c.UnauthRateLimit = rl("UNAUTH", 30, 20)
	c.AdminRateLimit = rl("ADMIN", 3, 3)
	c.TwoFactorRateLimit = rl("TWOFACTOR", 10, 10)
	c.RateLimitMaxKeys = r.Int("WARDEND_RATELIMIT_MAX_KEYS", 100_000, 100, 10_000_000)
	c.MailPerRecipientPerHour = r.Int("WARDEND_MAIL_PER_RECIPIENT_PER_HOUR", 3, 1, 1000)
	c.MailUnauthPerHour = r.Int("WARDEND_MAIL_UNAUTH_PER_HOUR", 300, 1, 1_000_000)
	c.UnauthHashConcurrency = r.Int("WARDEND_UNAUTH_HASH_CONCURRENCY", 0, 0, 1024)

	c.TrustedProxies = r.Prefixes("WARDEND_TRUSTED_PROXIES")
	for _, p := range c.TrustedProxies {
		// Trusting every address lets any client choose its own IP and so
		// escape every rate limit; refuse instead of failing open.
		if p.Bits() < 8 {
			r.Fail("WARDEND_TRUSTED_PROXIES", "%s is too broad (trust specific proxy networks only)", p)
		}
	}
	c.ClientIPHeader = r.String("WARDEND_CLIENT_IP_HEADER", "X-Forwarded-For")

	c.IconService = r.Enum("WARDEND_ICON_SERVICE", "internal", "internal", "none")
	c.IconCacheTTL = r.Duration("WARDEND_ICON_CACHE_TTL", 30*day, 0, 365*day)
	c.IconCacheNegTTL = r.Duration("WARDEND_ICON_CACHE_NEGTTL", 3*day, 0, 365*day)
	c.IconFetchTimeout = r.Duration("WARDEND_ICON_FETCH_TIMEOUT", 10*time.Second, time.Second, time.Minute)

	c.WebVaultEnabled = r.Bool("WARDEND_WEB_VAULT_ENABLED", true)
	c.WebVaultDir = r.String("WARDEND_WEB_VAULT_DIR", "web-vault")
	c.AllowedIframeAncestors = r.String("WARDEND_ALLOWED_IFRAME_ANCESTORS", "")
	c.AllowedConnectSrc = r.String("WARDEND_ALLOWED_CONNECT_SRC", "")

	c.AccessTokenLifetime = r.Duration("WARDEND_ACCESS_TOKEN_LIFETIME", 2*time.Hour, 5*time.Minute+time.Second, 24*time.Hour)
	c.RefreshTokenLifetime = r.Duration("WARDEND_REFRESH_TOKEN_LIFETIME", 30*day, time.Hour, 365*day)
	c.MobileRefreshTokenLifetime = r.Duration("WARDEND_MOBILE_REFRESH_TOKEN_LIFETIME", 90*day, time.Hour, 365*day)
	c.RefreshChainLifetime = r.Duration("WARDEND_REFRESH_CHAIN_LIFETIME", 90*day, time.Hour, 3650*day)
	c.TwoFactorRememberLifetime = r.Duration("WARDEND_2FA_REMEMBER_LIFETIME", 30*day, time.Hour, 365*day)
	c.InvitationLifetime = r.Duration("WARDEND_INVITATION_LIFETIME", 5*day, time.Hour, 90*day)
	c.EmailTokenLifetime = r.Duration("WARDEND_EMAIL_TOKEN_LIFETIME", 24*time.Hour, 5*time.Minute, 7*day)
	c.Disable2FARemember = r.Bool("WARDEND_DISABLE_2FA_REMEMBER", false)

	c.HTTPReadHeaderTimeout = r.Duration("WARDEND_HTTP_READ_HEADER_TIMEOUT", 10*time.Second, time.Second, 5*time.Minute)
	c.HTTPReadTimeout = r.Duration("WARDEND_HTTP_READ_TIMEOUT", 10*time.Minute, 10*time.Second, 24*time.Hour)
	c.HTTPBodyReadTimeout = r.Duration("WARDEND_HTTP_BODY_READ_TIMEOUT", 30*time.Second, time.Second, time.Hour)
	c.HTTPWriteProgressTimeout = r.Duration("WARDEND_HTTP_WRITE_PROGRESS_TIMEOUT", 60*time.Second, 5*time.Second, time.Hour)
	c.HTTPIdleTimeout = r.Duration("WARDEND_HTTP_IDLE_TIMEOUT", 2*time.Minute, time.Second, time.Hour)
	c.HTTPMaxHeaderBytes = r.Int("WARDEND_HTTP_MAX_HEADER_BYTES", 64<<10, 4<<10, 1<<20)
	c.HTTPMaxConnections = r.Int("WARDEND_HTTP_MAX_CONNECTIONS", 16384, 0, 10_000_000)
	if c.HTTPMaxConnections > 0 && c.HTTPMaxConnections < 64 {
		r.Fail("WARDEND_HTTP_MAX_CONNECTIONS", "must be 0 (no cap) or at least 64")
	}
	c.HTTPShutdownTimeout = r.Duration("WARDEND_HTTP_SHUTDOWN_TIMEOUT", 10*time.Second, time.Second, 10*time.Minute)

	loadSSO(r, c)

	errs := []error{r.Err()}
	errs = append(errs, c.validate())
	errs = append(errs, c.validateSSO()...)
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	return c, nil
}

func (c *Config) validate() error {
	var errs []error
	fail := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }

	if c.Domain == "" {
		fail("WARDEND_DOMAIN: required (public base URL, e.g. https://vault.example.com)")
	} else if u, err := url.Parse(c.Domain); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		fail("WARDEND_DOMAIN: must be an absolute http(s) URL without credentials, query or fragment")
	} else {
		c.DomainURL = u
		c.DomainOrigin = u.Scheme + "://" + u.Host
		c.DomainPath = strings.TrimRight(u.EscapedPath(), "/")
		if u.Scheme == "http" && !isLocalHost(u.Hostname()) {
			// Plain HTTP breaks the Web Crypto API in browsers and leaks
			// tokens; only allow it for local development.
			fail("WARDEND_DOMAIN: http is only allowed for localhost; use https")
		}
	}
	if c.DataDir == "" {
		fail("WARDEND_DATA_DIR: must not be empty")
	}
	if c.RSAKeyFile != "" && c.CodeKeyFile != "" && filepath.Clean(c.RSAKeyFile) == filepath.Clean(c.CodeKeyFile) {
		fail("WARDEND_RSA_KEY_FILE and WARDEND_CODE_KEY_FILE name the same file; they are two different keys")
	}
	if err := validDatabaseURL(c.DatabaseURL); err != nil {
		fail("WARDEND_DATABASE_URL: %v", err)
	}
	if c.DatabaseMaxIdleConns > c.DatabaseMaxOpenConns {
		fail("WARDEND_DATABASE_MAX_IDLE_CONNS must not be larger than WARDEND_DATABASE_MAX_OPEN_CONNS")
	}
	if _, _, err := net.SplitHostPort(c.ListenAddr); err != nil {
		fail("WARDEND_LISTEN_ADDR: %v", err)
	}
	if c.AdminToken != "" && !strings.HasPrefix(c.AdminToken, "$argon2id$") {
		fail("WARDEND_ADMIN_TOKEN: must be an Argon2id PHC string ($argon2id$v=19$...); plain-text tokens are refused")
	}
	if (c.SMTP.Host == "") != (c.SMTP.From == "") {
		fail("WARDEND_SMTP_HOST and WARDEND_SMTP_FROM must be set together")
	}
	if c.SMTP.From != "" && !strings.Contains(c.SMTP.From, "@") {
		fail("WARDEND_SMTP_FROM: not an email address")
	}
	if c.SMTP.Security == "off" && c.SMTP.Password != "" && c.SMTP.Host != "" && !isLocalHost(c.SMTP.Host) {
		fail("WARDEND_SMTP_SECURITY=off with a password would send credentials in clear text")
	}
	if c.SMTP.Username != "" && c.SMTP.Password == "" || c.SMTP.Username == "" && c.SMTP.Password != "" {
		fail("WARDEND_SMTP_USERNAME and WARDEND_SMTP_PASSWORD must be set together")
	}
	if c.SignupsVerify && c.SMTP.Host == "" {
		fail("WARDEND_SIGNUPS_VERIFY requires SMTP to be configured")
	}
	if c.RequireDeviceEmail && c.SMTP.Host == "" {
		fail("WARDEND_REQUIRE_DEVICE_EMAIL requires SMTP to be configured")
	}
	for _, s := range []struct{ k, v string }{
		{"WARDEND_ALLOWED_IFRAME_ANCESTORS", c.AllowedIframeAncestors},
		{"WARDEND_ALLOWED_CONNECT_SRC", c.AllowedConnectSrc},
	} {
		if strings.ContainsAny(s.v, ";,'\"\r\n") {
			fail("%s: must be a space separated list of CSP sources", s.k)
		}
	}
	switch strings.ToLower(c.ClientIPHeader) {
	case "x-forwarded-for", "x-real-ip", "cf-connecting-ip", "true-client-ip", "fly-client-ip":
	default:
		fail("WARDEND_CLIENT_IP_HEADER: unsupported header %q", c.ClientIPHeader)
	}
	if c.RefreshChainLifetime < c.AccessTokenLifetime {
		fail("WARDEND_REFRESH_CHAIN_LIFETIME must not be shorter than the access token lifetime")
	}
	if c.RefreshTokenLifetime < c.AccessTokenLifetime {
		fail("WARDEND_REFRESH_TOKEN_LIFETIME must not be shorter than the access token lifetime")
	}
	return errors.Join(errs...)
}

// validDatabaseURL accepts an empty value (SQLite) or a PostgreSQL URL. The
// error never quotes the value: it holds the database password.
func validDatabaseURL(v string) error {
	if v == "" {
		return nil
	}
	scheme, _, ok := strings.Cut(v, "://")
	switch strings.ToLower(scheme) {
	case "postgres", "postgresql":
		if !ok {
			break
		}
		u, err := url.Parse(v)
		if err != nil || u.Host == "" {
			return errors.New("not a valid URL (expected postgresql://user:password@host:5432/dbname?sslmode=verify-full)")
		}
		return nil
	case "mysql", "mariadb":
		return errors.New("MySQL and MariaDB are not supported; use PostgreSQL, or unset it for SQLite")
	}
	return errors.New("only postgres:// and postgresql:// URLs are supported; unset it to use SQLite in the data directory")
}

func isLocalHost(h string) bool {
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.IsLoopback()
	}
	return false
}
