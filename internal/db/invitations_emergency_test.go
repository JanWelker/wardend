package db

import (
	"context"
	"path/filepath"
	"testing"
)

// Migration 0302 removes the invitation rows of origin 'emergency' that older
// versions left behind; admin and organization invitations and rows from
// before the origin column stay.
func TestInvitationsEmergencyRowsMigration(t *testing.T) {
	ctx := context.Background()
	d, err := Open(ctx, filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, q := range []string{
		`DELETE FROM schema_migrations WHERE version=302`,
		`INSERT INTO invitations (email, origin) VALUES ('e@example.com', 'emergency'), ('i@example.com', 'invite'), ('n@example.com', NULL)`,
	} {
		if _, err := d.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := Migrate(ctx, d); err != nil {
		t.Fatal(err)
	}
	rows, err := d.QueryContext(ctx, `SELECT email FROM invitations ORDER BY email`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			t.Fatal(err)
		}
		got = append(got, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "i@example.com" || got[1] != "n@example.com" {
		t.Fatalf("remaining invitations: %v", got)
	}
}
