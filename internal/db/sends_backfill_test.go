package db

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// Migration 0201 moves a file Send's size and pending state out of the
// client-influenced data column. Existing SQLite rows get them from data;
// one whose size cannot be read counts over any quota, not as zero.
func TestSendFileColumnsBackfill(t *testing.T) {
	ctx := context.Background()
	d, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	var before, after []Migration
	for _, m := range ms {
		if m.Version < 201 {
			before = append(before, m)
		} else {
			after = append(after, m)
		}
	}
	if err := apply(ctx, d, before); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO users (uuid, created_at, updated_at, email, name, password_hash, salt,
		password_iterations, security_stamp, client_kdf_iter) VALUES ('u', 't', 't', 'a@example.com', 'a', x'', x'', 1, 's', 1)`); err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		id, data    string
		atype       int
		wantSize    int64
		wantPending int
	}{
		{"done", `{"id":"f","size":600,"validated":true}`, 1, 600, 0},
		{"pending", `{"id":"f","size":700,"validated":false}`, 1, 700, 1},
		{"nul", `{"id":"f","x":"\u0000","size":800,"validated":true}`, 1, 800, 0},
		{"string size", `{"id":"f","size":"900","validated":true}`, 1, 900, 0},
		{"no size", `{"id":"f","validated":true}`, 1, 1 << 40, 0},
		{"not json", `{"id":`, 1, 1 << 40, 0},
		{"text send", `{"text":"x"}`, 0, 0, 0},
	}
	for _, r := range rows {
		if _, err := d.Exec(`INSERT INTO sends (uuid, user_uuid, name, atype, data, akey, creation_date, revision_date,
			deletion_date) VALUES (?, 'u', 'n', ?, ?, 'k', 't', 't', 't')`, r.id, r.atype, r.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := apply(ctx, d, after); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		var size int64
		var pending int
		if err := d.QueryRow(`SELECT file_size, file_pending FROM sends WHERE uuid=?`, r.id).Scan(&size, &pending); err != nil {
			t.Fatal(err)
		}
		if size != r.wantSize || pending != r.wantPending {
			t.Errorf("%s: file_size %d, file_pending %d; want %d, %d", r.id, size, pending, r.wantSize, r.wantPending)
		}
	}
}
