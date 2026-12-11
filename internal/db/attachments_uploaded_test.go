package db

import (
	"context"
	"path/filepath"
	"testing"
)

// Migration 0100 marks every attachment that exists when it runs as
// uploaded, and gives it a creation time; rows created afterwards start
// pending.
func TestAttachmentsUploadedBackfill(t *testing.T) {
	ctx := context.Background()
	d, err := Open(ctx, filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	// Back to the schema before the migration.
	for _, q := range []string{
		`DROP INDEX idx_attachments_pending`,
		`ALTER TABLE attachments DROP COLUMN created_at`,
		`ALTER TABLE attachments DROP COLUMN uploaded_at`,
		`DELETE FROM schema_migrations WHERE version=100`,
		`INSERT INTO users (uuid, created_at, updated_at, email, name, password_hash, salt, password_iterations, security_stamp, client_kdf_iter)
			VALUES ('u1', 'x', 'x', 'a@example.com', 'a', x'00', x'00', 1, 's', 1)`,
		`INSERT INTO ciphers (uuid, created_at, updated_at, user_uuid, atype, name, data) VALUES ('c1', 'x', 'x', 'u1', 1, 'n', '{}')`,
		`INSERT INTO attachments (id, cipher_uuid, file_name, file_size) VALUES ('a1', 'c1', 'f', 1), ('a2', 'c1', 'f', 2)`,
	} {
		if _, err := d.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := Migrate(ctx, d); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM attachments WHERE uploaded_at IS NULL OR created_at IS NULL`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("%d existing attachments not marked uploaded", pending)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO attachments (id, cipher_uuid, file_name, file_size) VALUES ('a3', 'c1', 'f', 3)`); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM attachments WHERE uploaded_at IS NULL`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 1 {
		t.Fatalf("new attachment pending = %d, want 1", pending)
	}
}
