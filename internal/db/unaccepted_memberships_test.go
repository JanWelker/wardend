package db

import (
	"context"
	"path/filepath"
	"testing"
)

// Migration 0301 returns every Accepted membership, and every revoked one
// that was Accepted, to Invited: earlier versions accepted existing accounts
// without their consent when mail was off, and those rows cannot be told
// apart from consented ones. Confirmed, Invited and other revoked rows stay.
func TestUnacceptedMembershipsMigration(t *testing.T) {
	ctx := context.Background()
	d, err := Open(ctx, filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, q := range []string{
		`DELETE FROM schema_migrations WHERE version=301`,
		`INSERT INTO users (uuid, created_at, updated_at, email, name, password_hash, salt, password_iterations, security_stamp, client_kdf_iter)
			VALUES ('u1', 'x', 'x', 'a@example.com', 'a', x'00', x'00', 1, 's', 1)`,
		`INSERT INTO organizations (uuid, name, billing_email) VALUES ('o1', 'O', 'a@example.com'), ('o2', 'O', 'a@example.com'),
			('o3', 'O', 'a@example.com'), ('o4', 'O', 'a@example.com'), ('o5', 'O', 'a@example.com'), ('o6', 'O', 'a@example.com')`,
		`INSERT INTO users_organizations (uuid, user_uuid, org_uuid, status, atype, akey, status_before_revoke) VALUES
			('accepted', 'u1', 'o1', 1, 2, '', NULL),
			('confirmed', 'u1', 'o2', 2, 2, 'k', NULL),
			('invited', 'u1', 'o3', 0, 2, '', NULL),
			('revoked-accepted', 'u1', 'o4', -1, 2, '', 1),
			('revoked-confirmed', 'u1', 'o5', -1, 2, 'k', 2),
			('revoked-old', 'u1', 'o6', -1, 2, '', NULL)`,
	} {
		if _, err := d.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := Migrate(ctx, d); err != nil {
		t.Fatal(err)
	}
	want := map[string][2]any{
		"accepted":          {0, nil},
		"confirmed":         {2, nil},
		"invited":           {0, nil},
		"revoked-accepted":  {-1, int64(0)},
		"revoked-confirmed": {-1, int64(2)},
		"revoked-old":       {-1, nil},
	}
	for id, w := range want {
		var status int
		var before any
		if err := d.QueryRowContext(ctx, `SELECT status, status_before_revoke FROM users_organizations WHERE uuid=?`, id).
			Scan(&status, &before); err != nil {
			t.Fatal(err)
		}
		if status != w[0] || before != w[1] {
			t.Errorf("%s: status %d before %v, want %v %v", id, status, before, w[0], w[1])
		}
	}
}
