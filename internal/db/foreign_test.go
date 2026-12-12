package db

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeSQLite(t *testing.T, path string, stmts ...string) {
	t.Helper()
	d, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, s := range stmts {
		if _, err := d.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
}

// A database another program created stops startup with a message that
// says what it is, and the file is not changed at all.
func TestOpenRefusesForeignDatabase(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		stmts []string
		want  string
	}{
		{"vaultwarden", []string{
			`CREATE TABLE __diesel_schema_migrations (version TEXT PRIMARY KEY, run_on TIMESTAMP)`,
			`CREATE TABLE users (uuid TEXT PRIMARY KEY, email TEXT)`,
			`INSERT INTO users VALUES ('u1', 'a@example.com')`,
		}, "vaultwarden"},
		{"unknown program", []string{`CREATE TABLE users (id INTEGER)`, `CREATE TABLE ciphers (id INTEGER)`}, "another program"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "db.sqlite3")
			makeSQLite(t, path, tc.stmts...)
			before, _ := os.ReadFile(path)
			d, err := Open(ctx, path)
			if err == nil {
				d.Close()
				t.Fatal("opened a foreign database")
			}
			if !errors.Is(err, ErrForeignDatabase) || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "not changed") {
				t.Fatalf("error %q", err)
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("the foreign database file was changed")
			}
			if _, err := os.Stat(path + "-wal"); err == nil {
				t.Fatal("a WAL file was created next to the foreign database")
			}
		})
	}

	t.Run("not a database", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "db.sqlite3")
		if err := os.WriteFile(path, []byte("this is a text file, not SQLite, padded to be long enough"), 0o600); err != nil {
			t.Fatal(err)
		}
		if d, err := Open(ctx, path); err == nil || !errors.Is(err, ErrForeignDatabase) {
			if d != nil {
				d.Close()
			}
			t.Fatalf("error %v", err)
		}
	})

	// Unrelated tables (a shared database) keep working, as before.
	t.Run("unrelated tables", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "db.sqlite3")
		makeSQLite(t, path, `CREATE TABLE notes (id INTEGER)`)
		d, err := Open(ctx, path)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		d.Close()
	})
}
