package db

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// Without an sslmode in the URL or PGSSLMODE the connection verifies the
// server's certificate and name, with no plaintext fallback. Weaker modes
// apply only when chosen, and UnverifiedHosts, which reads pgx's parsed
// configuration, reports them.
func TestDefaultSSLModeVerifies(t *testing.T) {
	const base = "postgres://app:pw@db.example.com:5432/app"
	cases := []struct {
		name, url, env string
		verified       bool // certificate and host name checked, no fallback
	}{
		{"default", base, "", true},
		{"default after other parameters", base + "?connect_timeout=5", "", true},
		{"default after an empty query", base + "?", "", true},
		{"explicit verify-full", base + "?sslmode=verify-full", "", true},
		{"explicit disable", base + "?sslmode=disable", "", false},
		{"explicit prefer", base + "?sslmode=prefer", "", false},
		{"explicit require", base + "?sslmode=require", "", false},
		{"PGSSLMODE disable", base, "disable", false},
		{"URL wins over PGSSLMODE", base + "?sslmode=verify-full", "disable", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("PGSSLMODE", c.env)
			cfg, err := ParsePostgresURL(c.url)
			if err != nil {
				t.Fatal(err)
			}
			verified := cfg.TLSConfig != nil && !cfg.TLSConfig.InsecureSkipVerify && cfg.TLSConfig.ServerName == "db.example.com" &&
				len(cfg.Fallbacks) == 0
			if verified != c.verified {
				t.Errorf("verified = %v (tls %v, fallbacks %d), want %v", verified, cfg.TLSConfig != nil, len(cfg.Fallbacks), c.verified)
			}
			if got := UnverifiedHosts(cfg); (len(got) == 0) != c.verified {
				t.Errorf("UnverifiedHosts = %v, want none: %v", got, c.verified)
			}
		})
	}
	t.Setenv("PGSSLMODE", "bogus")
	if _, err := ParsePostgresURL(base); err == nil {
		t.Error("an invalid PGSSLMODE was accepted")
	}
}

// pgx parses the URL itself: it takes the last of repeated parameters and
// reads ssl=true as sslmode=require. Such URLs are refused, so wardend's
// reading and the connection cannot disagree (second review, N-S1).
func TestAmbiguousURLRefused(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	const base = "postgres://app:pw@db.example.com:5432/app"
	for _, u := range []string{
		base + "?sslmode=verify-full&sslmode=disable",
		base + "?sslmode=verify-full&sslmode=require",
		base + "?sslmode=verify-full&ssl=true",
		base + "?ssl=true",
		base + "?application_name=a&application_name=b",
		base + "?sslmode=bogus",
		base + "?sslmode=verify-full#frag",
		base + "?default_transaction_isolation=serializable",
		base + "?default_transaction_isolation=repeatable%20read",
		"host=db.example.com dbname=app sslmode=disable",
	} {
		if _, err := ParsePostgresURL(u); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
}

// Adding the default sslmode leaves the other parameters as written
// (second review, L1: re-encoding wrote spaces as "+").
func TestDefaultSSLModeKeepsParameters(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	const u = "postgres://app:pw@db.example.com/app?application_name=my%20app&options=-c%20search_path%3Dvault"
	cfg, err := ParsePostgresURL(u)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.RuntimeParams["application_name"]; got != "my app" {
		t.Errorf("application_name = %q, want %q", got, "my app")
	}
	if got := cfg.RuntimeParams["options"]; got != "-c search_path=vault" {
		t.Errorf("options = %q, want %q", got, "-c search_path=vault")
	}
}

// Every host is judged, not only the first (second review, L2): a local
// first host does not hide a remote fallback reached in plaintext.
func TestUnverifiedHostsChecksEveryHost(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	cases := []struct {
		url  string
		want []string
	}{
		{"postgres://app:pw@127.0.0.1:5432,db.example.com:5433/app?sslmode=disable", []string{"db.example.com:5433"}},
		{"postgres://app:pw@db.example.com:5432/app?sslmode=prefer", []string{"db.example.com:5432"}},
		{"postgres://app:pw@localhost:5432/app?sslmode=disable", nil},
		{"postgres://app:pw@127.0.0.1:5432,db.example.com:5433/app", nil},
		{"postgres://app:pw@db.example.com:5432/app?sslmode=verify-ca", nil},
	}
	for _, c := range cases {
		cfg, err := ParsePostgresURL(c.url)
		if err != nil {
			t.Fatalf("%s: %v", c.url, err)
		}
		if got := UnverifiedHosts(cfg); !slices.Equal(got, c.want) {
			t.Errorf("%s: UnverifiedHosts = %v, want %v", c.url, got, c.want)
		}
	}
}

func TestRetryableConnectError(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{&pgconn.PgError{Code: "57P03"}, true}, // the database system is starting up
		{errors.New("dial tcp: connection refused"), true},
		{&pgconn.PgError{Code: "28P01"}, false}, // password
		{&pgconn.PgError{Code: "3D000"}, false}, // unknown database
		{&pgconn.PgError{Code: "22023"}, false}, // invalid parameter value
		{&pgconn.PgError{Code: "42704"}, false}, // unknown parameter
		{fmt.Errorf("tls: %w", x509.UnknownAuthorityError{}), false},
		{fmt.Errorf("tls: %w", x509.HostnameError{}), false},
		{errors.New("failed to connect: server refused TLS connection"), false},
	}
	for _, c := range cases {
		if got := retryableConnectError(c.err); got != c.want {
			t.Errorf("retryableConnectError(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestSQLiteAccounts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "db.sqlite3")
	if n, err := SQLiteAccounts(ctx, path); n != 0 || err != nil {
		t.Fatalf("missing file: %d, %v", n, err)
	}
	d, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := SQLiteAccounts(ctx, path); n != 0 || err != nil {
		t.Fatalf("empty database: %d, %v", n, err)
	}
	for _, id := range []string{"a", "b"} {
		if _, err := d.Exec(`INSERT INTO users (uuid, created_at, updated_at, email, name, password_hash, salt,
			password_iterations, security_stamp, client_kdf_iter) VALUES (?, 't', 't', ?, 'n', x'', x'', 1, 's', 1)`,
			id, id+"@example.com"); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := SQLiteAccounts(ctx, path); n != 2 || err != nil {
		t.Fatalf("two accounts: %d, %v", n, err)
	}
	d.Close()
	// Read-only: it never creates a file.
	other := filepath.Join(dir, "none.sqlite3")
	if _, err := SQLiteAccounts(ctx, other); err != nil {
		t.Fatal(err)
	}
	if d2, err := sql.Open("sqlite", "file:"+other+"?mode=ro"); err == nil {
		if d2.Ping() == nil {
			t.Error("SQLiteAccounts created a database file")
		}
		d2.Close()
	}
}
