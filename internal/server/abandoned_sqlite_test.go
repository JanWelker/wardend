package server

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/db"
	"github.com/JanWelker/wardend/internal/db/dbtest"
)

func addUser(t *testing.T, d *sql.DB, id string) {
	t.Helper()
	if _, err := d.Exec(`INSERT INTO users (uuid, created_at, updated_at, email, name, password_hash, salt,
		password_iterations, security_stamp, client_kdf_iter) VALUES (?, 't', 't', ?, 'n', ?, ?, 1, 's', 1)`,
		id, id+"@example.com", []byte{}, []byte{}); err != nil {
		t.Fatal(err)
	}
}

// Switching an install that has accounts in SQLite to an empty PostgreSQL
// database must not come up as an empty vault without the operator saying so.
// target stands in for the PostgreSQL database (any migrated database).
func TestAbandonedSQLiteRefused(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cases := []struct {
		name         string
		sqliteUsers  int // -1: no file
		targetUsers  int
		ignoreSQLite bool
		wantErr      bool
	}{
		{"no SQLite file", -1, 0, false, false},
		{"SQLite without accounts", 0, 0, false, false},
		{"SQLite with accounts, empty target", 2, 0, false, true},
		{"override", 2, 0, true, false},
		{"target already in use", 2, 1, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := &config.Config{DataDir: t.TempDir(), DatabaseIgnoreSQLite: c.ignoreSQLite}
			if c.sqliteUsers >= 0 {
				s, err := db.Open(ctx, filepath.Join(cfg.DataDir, DBFile))
				if err != nil {
					t.Fatal(err)
				}
				for i := range c.sqliteUsers {
					addUser(t, s, "s"+string(rune('a'+i)))
				}
				s.Close()
			}
			target := dbtest.Open(t) //nolint:contextcheck // dbtest uses the test's own context
			for i := range c.targetUsers {
				addUser(t, target, "t"+string(rune('a'+i)))
			}
			err := checkAbandonedSQLite(ctx, cfg, target, log)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, want error %v", err, c.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "WARDEND_DATABASE_IGNORE_SQLITE") {
				t.Errorf("message does not name the override: %v", err)
			}
		})
	}
}

// openDB runs the check when PostgreSQL is configured.
func TestOpenDBRefusesAbandonedSQLite(t *testing.T) {
	if !dbtest.Postgres() {
		t.Skip("PostgreSQL only")
	}
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{DataDir: t.TempDir(), DatabaseURL: dbtest.SchemaURL(t), DatabaseMaxOpenConns: 4}
	s, err := db.Open(ctx, filepath.Join(cfg.DataDir, DBFile))
	if err != nil {
		t.Fatal(err)
	}
	addUser(t, s, "a")
	s.Close()
	if d, err := openDB(ctx, cfg, log); err == nil {
		d.Close()
		t.Fatal("started on an empty PostgreSQL database next to a SQLite database with an account")
	}
	cfg.DatabaseIgnoreSQLite = true
	d, err := openDB(ctx, cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
}
