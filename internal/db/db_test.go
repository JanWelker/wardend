package db

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestOpenAppliesMigrations(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "test.db")
	d, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	ms, _ := Migrations()
	var n int
	if err := d.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != len(ms) {
		t.Fatalf("applied %d migrations, want %d", n, len(ms))
	}
	for _, table := range []string{"users", "devices", "ciphers", "organizations", "users_organizations", "sends",
		"emergency_access", "auth_requests", "twofactor", "event", "webauthn_credentials", "archives"} {
		var name string
		if err := d.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&name); err != nil {
			t.Errorf("table %s missing: %v", table, err)
		}
	}

	// Re-opening is idempotent.
	d.Close()
	d2, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	d2.Close()
}

func TestForeignKeysEnforced(t *testing.T) {
	d, err := Open(context.Background(), filepath.Join(t.TempDir(), "fk.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	_, err = d.Exec(`INSERT INTO folders (uuid, created_at, updated_at, user_uuid, name) VALUES ('f','t','t','nouser','n')`)
	if err == nil {
		t.Fatal("insert with dangling foreign key succeeded")
	}
	var mode string
	if err := d.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q, %v", mode, err)
	}
}

func TestMigrationNaming(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		ok    bool
	}{
		{"valid", map[string]string{"migrations/0001_a.sql": "", "migrations/0100_b.sql": ""}, true},
		{"bad name", map[string]string{"migrations/1_a.sql": ""}, false},
		{"uppercase", map[string]string{"migrations/0002_Bad.sql": ""}, false},
		{"duplicate version", map[string]string{"migrations/0003_a.sql": "", "migrations/0003_b.sql": ""}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fsys := fstest.MapFS{}
			for k, v := range c.files {
				fsys[k] = &fstest.MapFile{Data: []byte(v)}
			}
			_, err := loadMigrations(fsys, "migrations")
			if (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok=%v", err, c.ok)
			}
		})
	}
}

func TestOutOfOrderMigrationApplied(t *testing.T) {
	ctx := context.Background()
	d, err := Open(ctx, filepath.Join(t.TempDir(), "o.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	high := Migration{Version: 9100, Name: "high", SQL: "CREATE TABLE t_high (x INTEGER)"}
	if err := apply(ctx, d, []Migration{high}); err != nil {
		t.Fatal(err)
	}
	low := Migration{Version: 9050, Name: "low", SQL: "CREATE TABLE t_low (x INTEGER)"}
	if err := apply(ctx, d, []Migration{low, high}); err != nil {
		t.Fatal(err)
	}
	var n int
	d.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name='t_low'").Scan(&n)
	if n != 1 {
		t.Fatal("lower-numbered migration arriving later was not applied")
	}
	// A failing migration rolls back and is not recorded.
	bad := Migration{Version: 9200, Name: "bad", SQL: "CREATE TABLE t_bad (x INTEGER); SELECT nonsense FROM nowhere"}
	if err := apply(ctx, d, []Migration{bad}); err == nil {
		t.Fatal("bad migration succeeded")
	}
	d.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE version=9200").Scan(&n)
	if n != 0 {
		t.Fatal("failed migration recorded")
	}
}

// A database that a newer wardend migrated is refused, untouched, with the
// version and the way out in the message; the same database opens again
// once the binary knows that version.
func TestNewerSchemaRefused(t *testing.T) {
	ctx := context.Background()
	d, err := Open(ctx, filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec(`INSERT INTO schema_migrations (version, name, applied_at) VALUES (9999, 'from_the_future', '2030-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	err = Migrate(ctx, d)
	if !errors.Is(err, ErrSchemaNewer) {
		t.Fatalf("Migrate on a newer schema: %v", err)
	}
	for _, want := range []string{"9999", "newer image", "restore the backup"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q: %v", want, err)
		}
	}
	ms, _ := Migrations()
	known := Migration{Version: 9999, Name: "from_the_future", SQL: "SELECT 1"}
	if err := apply(ctx, d, append(ms, known)); err != nil {
		t.Fatalf("a binary that knows the version must start: %v", err)
	}
}
