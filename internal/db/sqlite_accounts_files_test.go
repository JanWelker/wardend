package db_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/JanWelker/wardend/internal/db"
)

// Counting the accounts of an unused SQLite database (the check before
// starting on PostgreSQL) reads it without leaving -wal or -shm files next
// to it.
func TestSQLiteAccountsLeavesNoFiles(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db.sqlite3")
	d, err := db.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO users (uuid, created_at, updated_at, email, name, password_hash, salt,
		password_iterations, security_stamp, client_kdf_iter) VALUES ('u', 't', 't', 'a@example.com', 'a', x'', x'', 1, 's', 1)`); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + s); err == nil {
			t.Fatalf("%s left by a clean close", s)
		}
	}
	n, err := db.SQLiteAccounts(ctx, path)
	if err != nil || n != 1 {
		t.Fatalf("SQLiteAccounts = %d, %v", n, err)
	}
	for _, s := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + s); err == nil {
			t.Errorf("%s left behind by the account count", s)
		}
	}
}
