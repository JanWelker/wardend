package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(kv ...string) LookupFunc {
	m := map[string]string{"WARDEND_DOMAIN": "https://vault.example.com"}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return MapLookup(m)
}

func TestLoadDefaults(t *testing.T) {
	c, err := Load(env())
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name string
		ok   bool
	}{
		{"origin", c.DomainOrigin == "https://vault.example.com"},
		{"path", c.DomainPath == ""},
		{"https", c.IsHTTPS()},
		{"signups off", !c.SignupsAllowed},
		{"invitations on", c.InvitationsAllowed},
		{"org all", len(c.OrgCreationUsers) == 1 && c.OrgCreationUsers[0] == "all"},
		{"iterations", c.PasswordIterations == DefaultPasswordIterations},
		{"smtp port", c.SMTP.Port == 587},
		{"smtp security", c.SMTP.Security == "starttls"},
		{"mail disabled", !c.MailEnabled()},
		{"client ip header", c.ClientIPHeader == "X-Forwarded-For"},
		{"no proxies", len(c.TrustedProxies) == 0},
		{"listen", c.ListenAddr == "127.0.0.1:8000"},
		{"log level", c.LogLevel == "info"},
		{"login rl", c.LoginRateLimit.Burst == 10 && c.LoginRateLimit.PerMinute == 10},
		{"access lifetime", c.AccessTokenLifetime == 2*time.Hour},
		{"admin token empty", c.AdminToken == ""},
		{"sqlite by default", c.DatabaseURL == ""},
		{"pool", c.DatabaseMaxOpenConns == 10 && c.DatabaseMaxIdleConns == 5 && c.DatabaseConnMaxLifetime == 30*time.Minute},
		{"startup timeout", c.DatabaseStartupTimeout == 2*time.Minute},
		{"ignore sqlite off", !c.DatabaseIgnoreSQLite},
	}
	for _, tc := range checks {
		if !tc.ok {
			t.Errorf("default check failed: %s", tc.name)
		}
	}
}

func TestDefaultDoesNotPanic(t *testing.T) {
	if c := Default(); c.DomainOrigin != "http://localhost:8000" {
		t.Errorf("origin = %q", c.DomainOrigin)
	}
}

func TestLoadNilLookupUsesEnv(t *testing.T) {
	t.Setenv("WARDEND_DOMAIN", "https://env.example.com")
	c, err := Load(nil)
	if err != nil || c.DomainOrigin != "https://env.example.com" {
		t.Fatalf("c=%v err=%v", c, err)
	}
}

func TestDomainParsing(t *testing.T) {
	tests := []struct {
		domain, origin, path string
	}{
		{"https://vault.example.com", "https://vault.example.com", ""},
		{"https://vault.example.com/", "https://vault.example.com", ""},
		{"https://example.com/vault/", "https://example.com", "/vault"},
		{"https://example.com/a/b", "https://example.com", "/a/b"},
		{"https://example.com:8443/vault", "https://example.com:8443", "/vault"},
		{"http://localhost:8000", "http://localhost:8000", ""},
		{"http://127.0.0.1:8000", "http://127.0.0.1:8000", ""},
		{"http://[::1]:8000", "http://[::1]:8000", ""},
		{"http://app.localhost", "http://app.localhost", ""},
	}
	for _, tt := range tests {
		t.Run(tt.domain, func(t *testing.T) {
			c, err := Load(env("WARDEND_DOMAIN", tt.domain))
			if err != nil {
				t.Fatal(err)
			}
			if c.DomainOrigin != tt.origin || c.DomainPath != tt.path {
				t.Errorf("origin=%q path=%q", c.DomainOrigin, c.DomainPath)
			}
		})
	}
}

func TestLoadRejects(t *testing.T) {
	tests := []struct {
		name string
		kv   []string
		want string
	}{
		{"missing domain", []string{"WARDEND_DOMAIN", ""}, "WARDEND_DOMAIN: required"},
		{"http remote", []string{"WARDEND_DOMAIN", "http://vault.example.com"}, "http is only allowed for localhost"},
		{"http remote ip", []string{"WARDEND_DOMAIN", "http://192.168.1.5"}, "http is only allowed"},
		{"userinfo", []string{"WARDEND_DOMAIN", "https://user:pw@example.com"}, "without credentials"},
		{"query", []string{"WARDEND_DOMAIN", "https://example.com/?x=1"}, "without credentials, query"},
		{"fragment", []string{"WARDEND_DOMAIN", "https://example.com/#x"}, "without credentials, query"},
		{"ftp scheme", []string{"WARDEND_DOMAIN", "ftp://example.com"}, "absolute http(s)"},
		{"no scheme", []string{"WARDEND_DOMAIN", "example.com"}, "absolute http(s)"},
		{"plain admin token", []string{"WARDEND_ADMIN_TOKEN", "hunter2"}, "plain-text tokens are refused"},
		{"bad bool", []string{"WARDEND_SIGNUPS_ALLOWED", "yes"}, "invalid boolean"},
		{"bad int", []string{"WARDEND_SMTP_PORT", "abc"}, "invalid integer"},
		{"int too low", []string{"WARDEND_SMTP_PORT", "0"}, "must be between"},
		{"int too high", []string{"WARDEND_SMTP_PORT", "70000"}, "must be between"},
		{"iterations too low", []string{"WARDEND_PASSWORD_ITERATIONS", "10"}, "must be between"},
		{"client KDF iterations above what a client may choose", []string{"WARDEND_CLIENT_KDF_ITERATIONS", "2000001"}, "must be between"},
		{"bad int64", []string{"WARDEND_MAX_JSON_BODY", "1.5"}, "invalid integer"},
		{"int64 low", []string{"WARDEND_MAX_JSON_BODY", "10"}, "must be between"},
		{"bad duration", []string{"WARDEND_SMTP_TIMEOUT", "soon"}, "invalid duration"},
		{"duration low", []string{"WARDEND_SMTP_TIMEOUT", "1ms"}, "must be between"},
		{"duration high", []string{"WARDEND_SMTP_TIMEOUT", "100h"}, "must be between"},
		{"bad enum", []string{"WARDEND_LOG_LEVEL", "trace"}, "must be one of"},
		{"smtp host without from", []string{"WARDEND_SMTP_HOST", "smtp.example.com"}, "must be set together"},
		{"smtp from without host", []string{"WARDEND_SMTP_FROM", "a@example.com"}, "must be set together"},
		{"smtp from not email", []string{"WARDEND_SMTP_HOST", "h", "WARDEND_SMTP_FROM", "nope"}, "not an email address"},
		{"username without password", []string{"WARDEND_SMTP_HOST", "h", "WARDEND_SMTP_FROM", "a@b.c", "WARDEND_SMTP_USERNAME", "u"}, "USERNAME and WARDEND_SMTP_PASSWORD"},
		{"password without username", []string{"WARDEND_SMTP_HOST", "h", "WARDEND_SMTP_FROM", "a@b.c", "WARDEND_SMTP_PASSWORD", "p"}, "USERNAME and WARDEND_SMTP_PASSWORD"},
		{"smtp off with password remote", []string{"WARDEND_SMTP_HOST", "smtp.example.com", "WARDEND_SMTP_FROM", "a@b.c",
			"WARDEND_SMTP_SECURITY", "off", "WARDEND_SMTP_USERNAME", "u", "WARDEND_SMTP_PASSWORD", "p"}, "clear text"},
		{"signups verify without smtp", []string{"WARDEND_SIGNUPS_VERIFY", "true"}, "SIGNUPS_VERIFY requires SMTP"},
		{"device email without smtp", []string{"WARDEND_REQUIRE_DEVICE_EMAIL", "true"}, "REQUIRE_DEVICE_EMAIL requires SMTP"},
		{"csp semicolon", []string{"WARDEND_ALLOWED_IFRAME_ANCESTORS", "https://a.example; script-src *"}, "CSP sources"},
		{"csp quote", []string{"WARDEND_ALLOWED_CONNECT_SRC", "'unsafe-inline'"}, "CSP sources"},
		{"csp dquote", []string{"WARDEND_ALLOWED_CONNECT_SRC", `a"b`}, "CSP sources"},
		{"csp comma", []string{"WARDEND_ALLOWED_CONNECT_SRC", "a,b"}, "CSP sources"},
		{"client ip header", []string{"WARDEND_CLIENT_IP_HEADER", "X-Evil"}, "unsupported header"},
		{"bad cidr", []string{"WARDEND_TRUSTED_PROXIES", "10.0.0.0/33"}, "invalid CIDR"},
		{"bad ip", []string{"WARDEND_TRUSTED_PROXIES", "not-an-ip"}, "invalid IP"},
		{"bad listen", []string{"WARDEND_LISTEN_ADDR", "nonsense"}, "WARDEND_LISTEN_ADDR"},
		{"connection cap too small", []string{"WARDEND_HTTP_MAX_CONNECTIONS", "10"}, "at least 64"},
		{"hash concurrency negative", []string{"WARDEND_UNAUTH_HASH_CONCURRENCY", "-1"}, "must be between"},
		{"refresh shorter than access", []string{"WARDEND_ACCESS_TOKEN_LIFETIME", "10h", "WARDEND_REFRESH_TOKEN_LIFETIME", "2h"}, "must not be shorter"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Load(env(tt.kv...))
			if err == nil {
				t.Fatalf("expected error, got config %+v", c)
			}
			if c != nil {
				t.Error("config must be nil on error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

func TestLoadAccepts(t *testing.T) {
	phc := "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"
	tests := []struct {
		name string
		kv   []string
	}{
		{"argon2 admin token", []string{"WARDEND_ADMIN_TOKEN", phc}},
		{"smtp off localhost with password", []string{"WARDEND_SMTP_HOST", "localhost", "WARDEND_SMTP_FROM", "a@b.c",
			"WARDEND_SMTP_SECURITY", "off", "WARDEND_SMTP_USERNAME", "u", "WARDEND_SMTP_PASSWORD", "p"}},
		{"verify with smtp", []string{"WARDEND_SMTP_HOST", "h", "WARDEND_SMTP_FROM", "a@b.c", "WARDEND_SIGNUPS_VERIFY", "1"}},
		{"csp sources", []string{"WARDEND_ALLOWED_IFRAME_ANCESTORS", "https://a.example https://b.example"}},
		{"cf header", []string{"WARDEND_CLIENT_IP_HEADER", "cf-connecting-ip"}},
		{"bool 1/0", []string{"WARDEND_SIGNUPS_ALLOWED", "1", "WARDEND_SENDS_ALLOWED", "0"}},
		{"postgresql url", []string{"WARDEND_DATABASE_URL", "postgresql://app:pw@db.example.com:5432/app?sslmode=verify-full"}},
		{"postgres url", []string{"WARDEND_DATABASE_URL", "postgres://app:pw@db.example.com/app"}},
		{"pool settings", []string{"WARDEND_DATABASE_MAX_OPEN_CONNS", "20", "WARDEND_DATABASE_MAX_IDLE_CONNS", "20",
			"WARDEND_DATABASE_CONN_MAX_LIFETIME", "0s", "WARDEND_DATABASE_STARTUP_TIMEOUT", "0s"}},
		{"client KDF iterations at the maximum", []string{"WARDEND_CLIENT_KDF_ITERATIONS", "2000000"}},
		{"ignore sqlite", []string{"WARDEND_DATABASE_IGNORE_SQLITE", "true"}},
		{"no connection cap", []string{"WARDEND_HTTP_MAX_CONNECTIONS", "0", "WARDEND_UNAUTH_HASH_CONCURRENCY", "4"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Load(env(tt.kv...)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A database URL that is not PostgreSQL is refused, and the error never
// repeats it: it carries the password.
func TestDatabaseURLRejected(t *testing.T) {
	const pw = "hunter2-db-password"
	tests := []struct{ name, url, want string }{
		{"mysql", "mysql://app:" + pw + "@db.example.com/app", "MySQL and MariaDB are not supported"},
		{"sqlite path", "file:/data/" + pw + ".db", "only postgres:// and postgresql://"},
		{"keyword form", "host=db.example.com password=" + pw, "only postgres:// and postgresql://"},
		{"no host", "postgres://app:" + pw + "@/app", "not a valid URL"},
		{"bad port", "postgres://app:" + pw + "@db.example.com:port/app", "not a valid URL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(env("WARDEND_DATABASE_URL", tt.url))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			if strings.Contains(err.Error(), pw) || strings.Contains(err.Error(), "db.example.com") {
				t.Fatalf("error leaks the URL: %v", err)
			}
		})
	}
	if _, err := Load(env("WARDEND_DATABASE_MAX_OPEN_CONNS", "4", "WARDEND_DATABASE_MAX_IDLE_CONNS", "5")); err == nil {
		t.Error("more idle than open connections accepted")
	}
}

func TestDatabaseURLFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "uri")
	if err := os.WriteFile(p, []byte("postgresql://app:pw@db.example.com:5432/app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(env("WARDEND_DATABASE_URL_FILE", p))
	if err != nil {
		t.Fatal(err)
	}
	if c.DatabaseURL != "postgresql://app:pw@db.example.com:5432/app" {
		t.Fatalf("DatabaseURL = %q", c.DatabaseURL)
	}
}

func TestSMTPDefaultPorts(t *testing.T) {
	tests := map[string]int{"starttls": 587, "force_tls": 465, "off": 25}
	for sec, port := range tests {
		c, err := Load(env("WARDEND_SMTP_SECURITY", sec))
		if err != nil {
			t.Fatal(err)
		}
		if c.SMTP.Port != port {
			t.Errorf("%s: port %d, want %d", sec, c.SMTP.Port, port)
		}
	}
	c, err := Load(env("WARDEND_SMTP_PORT", "2525"))
	if err != nil || c.SMTP.Port != 2525 {
		t.Errorf("explicit port: %v %v", c, err)
	}
}

func TestMultipleErrorsReported(t *testing.T) {
	_, err := Load(env("WARDEND_DOMAIN", "", "WARDEND_SIGNUPS_ALLOWED", "maybe", "WARDEND_SMTP_PORT", "x",
		"WARDEND_CLIENT_IP_HEADER", "Bad", "WARDEND_ADMIN_TOKEN", "plain"))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, w := range []string{"WARDEND_DOMAIN", "invalid boolean", "invalid integer", "unsupported header", "plain-text"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("missing %q in %q", w, err)
		}
	}
}

func TestSecretFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	phc := "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"

	t.Run("read and strip newline", func(t *testing.T) {
		p := write("tok", phc+"\n")
		c, err := Load(env("WARDEND_ADMIN_TOKEN_FILE", p))
		if err != nil {
			t.Fatal(err)
		}
		if c.AdminToken != phc {
			t.Errorf("token = %q", c.AdminToken)
		}
	})
	t.Run("strip CRLF", func(t *testing.T) {
		p := write("tok2", "secret\r\n\r\n")
		r := NewReader(MapLookup(map[string]string{"X_FILE": p}))
		if got := r.Secret("X"); got != "secret" || r.Err() != nil {
			t.Errorf("got %q err %v", got, r.Err())
		}
	})
	t.Run("keeps inner and leading space", func(t *testing.T) {
		p := write("tok3", "  a b\n")
		r := NewReader(MapLookup(map[string]string{"X_FILE": p}))
		if got := r.Secret("X"); got != "  a b" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("both set", func(t *testing.T) {
		p := write("tok4", phc)
		_, err := Load(env("WARDEND_ADMIN_TOKEN", phc, "WARDEND_ADMIN_TOKEN_FILE", p))
		if err == nil || !strings.Contains(err.Error(), "not both") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("missing file", func(t *testing.T) {
		_, err := Load(env("WARDEND_SMTP_PASSWORD_FILE", filepath.Join(dir, "nope")))
		if err == nil || !strings.Contains(err.Error(), "cannot read secret file") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("plain var", func(t *testing.T) {
		r := NewReader(MapLookup(map[string]string{"X": " v "}))
		if got := r.Secret("X"); got != "v" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("unset", func(t *testing.T) {
		r := NewReader(MapLookup(nil))
		if got := r.Secret("X"); got != "" || r.Err() != nil {
			t.Errorf("got %q err %v", got, r.Err())
		}
	})
}

func TestSignupAllowedFor(t *testing.T) {
	tests := []struct {
		name    string
		allowed bool
		domains []string
		email   string
		want    bool
	}{
		{"closed", false, nil, "a@example.com", false},
		{"open", true, nil, "a@example.com", true},
		{"allowlist match", false, []string{"example.com"}, "a@example.com", true},
		{"allowlist case", false, []string{"example.com"}, "A@EXAMPLE.COM", true},
		{"allowlist mismatch", true, []string{"example.com"}, "a@evil.com", false},
		{"allowlist suffix not enough", true, []string{"example.com"}, "a@notexample.com", false},
		{"allowlist subdomain not enough", true, []string{"example.com"}, "a@sub.example.com", false},
		{"allowlist no at", true, []string{"example.com"}, "example.com", false},
		{"allowlist last at", false, []string{"example.com"}, "a@evil.com@example.com", false},
		{"allowlist trick", false, []string{"example.com"}, "a@example.com@evil.com", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{SignupsAllowed: tt.allowed, SignupsDomainsAllowed: tt.domains}
			if got := c.SignupAllowedFor(tt.email); got != tt.want {
				t.Errorf("got %v", got)
			}
		})
	}
}

func TestSignupDomainsLowercasedOnLoad(t *testing.T) {
	c, err := Load(env("WARDEND_SIGNUPS_DOMAINS_ALLOWED", "Example.COM, other.org"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.SignupAllowedFor("x@example.com") || !c.SignupAllowedFor("x@OTHER.org") {
		t.Errorf("domains = %v", c.SignupsDomainsAllowed)
	}
}

func TestCanCreateOrg(t *testing.T) {
	tests := []struct {
		name  string
		users []string
		email string
		want  bool
	}{
		{"all", []string{"all"}, "a@b.c", true},
		{"none", []string{"none"}, "a@b.c", false},
		{"list hit", []string{"a@b.c", "x@y.z"}, "a@b.c", true},
		{"list hit case", []string{"a@b.c"}, "A@B.C", true},
		{"list miss", []string{"a@b.c"}, "z@b.c", false},
		{"empty", nil, "a@b.c", false},
		{"all inside list is literal", []string{"all", "a@b.c"}, "z@b.c", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{OrgCreationUsers: tt.users}
			if got := c.CanCreateOrg(tt.email); got != tt.want {
				t.Errorf("got %v", got)
			}
		})
	}
	c, err := Load(env("WARDEND_ORG_CREATION_USERS", "Admin@Example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.CanCreateOrg("admin@example.com") || c.CanCreateOrg("other@example.com") {
		t.Error("loaded list not honoured")
	}
}

func TestPrefixes(t *testing.T) {
	r := NewReader(MapLookup(map[string]string{
		"P": "10.1.2.3/8, 192.168.0.1, ::1, 2001:db8::1234/32, ::ffff:1.2.3.4, ::ffff:172.16.0.0/108",
	}))
	got := r.Prefixes("P")
	if r.Err() != nil {
		t.Fatal(r.Err())
	}
	want := []string{"10.0.0.0/8", "192.168.0.1/32", "::1/128", "2001:db8::/32", "1.2.3.4/32", "172.16.0.0/12"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i, w := range want {
		if got[i].String() != w {
			t.Errorf("[%d] = %s, want %s", i, got[i], w)
		}
	}
	if !got[0].Contains(netip.MustParseAddr("10.200.0.1")) {
		t.Error("masked prefix should contain address")
	}
	if NewReader(MapLookup(nil)).Prefixes("P") != nil {
		t.Error("unset should be nil")
	}
	// L6: a mapped range must match the unmapped peer addresses.
	if !got[5].Contains(netip.MustParseAddr("172.20.1.1")) {
		t.Error("IPv4-mapped CIDR does not match IPv4 peers")
	}
	bad := NewReader(MapLookup(map[string]string{"P": "::ffff:0:0/80"}))
	bad.Prefixes("P")
	if bad.Err() == nil {
		t.Error("mapped CIDR wider than IPv4 accepted")
	}
}

func TestReaderHelpers(t *testing.T) {
	r := NewReader(MapLookup(map[string]string{"L": " a, ,b,, c ", "E": "WARN", "B": "TRUE", "BLANK": "  "}))
	if got := r.List("L"); strings.Join(got, "|") != "a|b|c" {
		t.Errorf("list = %v", got)
	}
	if got := r.Enum("E", "info", "info", "warn"); got != "warn" {
		t.Errorf("enum = %q", got)
	}
	if !r.Bool("B", false) {
		t.Error("bool")
	}
	if got := r.String("BLANK", "def"); got != "def" {
		t.Errorf("blank counts as unset, got %q", got)
	}
	if got := r.Int("MISSING", 7, 1, 10); got != 7 {
		t.Error("int default")
	}
	r.Fail("K", "bad %d", 1)
	if r.Err() == nil || !strings.Contains(r.Err().Error(), "K: bad 1") {
		t.Errorf("err = %v", r.Err())
	}
}

func TestTrustedProxiesTooBroad(t *testing.T) {
	for _, v := range []string{"0.0.0.0/0", "::/0", "10.0.0.0/8,0.0.0.0/1"} {
		_, err := Load(MapLookup(map[string]string{"WARDEND_DOMAIN": "https://vault.example.com", "WARDEND_TRUSTED_PROXIES": v}))
		if err == nil {
			t.Errorf("%s accepted", v)
		}
	}
	if _, err := Load(MapLookup(map[string]string{"WARDEND_DOMAIN": "https://vault.example.com", "WARDEND_TRUSTED_PROXIES": "10.0.0.0/8,fd00::/8"})); err != nil {
		t.Fatal(err)
	}
}

// The key file settings are paths, kept as given (the server reads the
// files); each may be set alone, and one file for both keys is refused.
func TestKeyFileSettings(t *testing.T) {
	c, err := Load(env("WARDEND_RSA_KEY_FILE", "/run/secrets/keys/rsa_key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if c.RSAKeyFile != "/run/secrets/keys/rsa_key.pem" || c.CodeKeyFile != "" {
		t.Errorf("got %q %q", c.RSAKeyFile, c.CodeKeyFile)
	}
	c, err = Load(env())
	if err != nil || c.RSAKeyFile != "" || c.CodeKeyFile != "" {
		t.Errorf("default: %q %q %v", c.RSAKeyFile, c.CodeKeyFile, err)
	}
	_, err = Load(env("WARDEND_RSA_KEY_FILE", "/k/x", "WARDEND_CODE_KEY_FILE", "/k/../k/x"))
	if err == nil || !strings.Contains(err.Error(), "name the same file") {
		t.Errorf("same file: %v", err)
	}
}
