package db

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// Without an sslmode in the URL or PGSSLMODE the connection verifies the
// server's certificate and name, with no plaintext fallback. Weaker modes
// apply only when chosen, and SSLMode reports them as insecure.
func TestDefaultSSLModeVerifies(t *testing.T) {
	const base = "postgres://app:pw@db.example.com:5432/app"
	cases := []struct {
		name, url, env string
		verified       bool // certificate and host name checked, no fallback
		insecure       bool
	}{
		{"default", base, "", true, false},
		{"explicit verify-full", base + "?sslmode=verify-full", "", true, false},
		{"explicit disable", base + "?sslmode=disable", "", false, true},
		{"explicit prefer", base + "?sslmode=prefer", "", false, true},
		{"explicit require", base + "?sslmode=require", "", false, true},
		{"PGSSLMODE disable", base, "disable", false, true},
		{"URL wins over PGSSLMODE", base + "?sslmode=verify-full", "disable", true, false},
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
			if insecure, _ := SSLMode(c.url); insecure != c.insecure {
				t.Errorf("SSLMode insecure = %v, want %v", insecure, c.insecure)
			}
		})
	}
	t.Setenv("PGSSLMODE", "bogus")
	if _, err := ParsePostgresURL(base); err == nil {
		t.Error("an invalid PGSSLMODE was accepted")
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
