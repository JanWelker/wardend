package db

import (
	"context"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
)

// Migration 0501 removes duplicate grants of one grantor and grantee (kept:
// highest status, then oldest, then smallest uuid) before it creates the
// unique indexes, so an upgrade of a database that already holds duplicates
// does not fail.
func TestEmergencyUniqueMigrationDeduplicates(t *testing.T) {
	ctx := context.Background()
	d, err := Open(ctx, filepath.Join(t.TempDir(), "e.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	stmts := []string{
		`DROP INDEX uq_emergency_access_grantor_email`,
		`DROP INDEX uq_emergency_access_grantor_grantee`,
		`DELETE FROM schema_migrations WHERE version=501`,
	}
	for _, u := range []string{"g", "b", "c"} {
		stmts = append(stmts, `INSERT INTO users (uuid, created_at, updated_at, email, name, password_hash, salt, password_iterations, security_stamp, client_kdf_iter)
			VALUES ('`+u+`', 'x', 'x', '`+u+`@example.com', 'n', x'00', x'00', 1, 's', 1)`)
	}
	ins := func(id, grantee, email string, status int, created string) string {
		gv, ev := "NULL", "NULL"
		if grantee != "" {
			gv = "'" + grantee + "'"
		}
		if email != "" {
			ev = "'" + email + "'"
		}
		return `INSERT INTO emergency_access (uuid, grantor_uuid, grantee_uuid, email, atype, status, wait_time_days, updated_at, created_at)
			VALUES ('` + id + `', 'g', ` + gv + `, ` + ev + `, 0, ` + strconv.Itoa(status) + `, 1, 'x', '` + created + `')`
	}
	stmts = append(stmts,
		// invite by e-mail, three times: the oldest stays
		ins("e1", "", "new@example.com", 0, "2"),
		ins("e2", "", "NEW@example.com", 0, "1"),
		ins("e3", "", "new@example.com", 0, "3"),
		// linked to b, twice: the more advanced (confirmed) stays
		ins("l1", "b", "", 1, "1"),
		ins("l2", "b", "", 2, "2"),
		// a pending invite for c's address next to a grant linked to c
		ins("p1", "", "c@example.com", 0, "1"),
		ins("p2", "c", "", 1, "2"),
	)
	for _, q := range stmts {
		if _, err := d.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := Migrate(ctx, d); err != nil {
		t.Fatalf("migrate with duplicates: %v", err)
	}
	rows, err := d.QueryContext(ctx, `SELECT uuid FROM emergency_access ORDER BY uuid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		got = append(got, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"e2", "l2", "p2"}; !slices.Equal(got, want) {
		t.Fatalf("remaining grants %v, want %v", got, want)
	}
	if _, err := d.ExecContext(ctx, ins("dup", "b", "", 1, "9")); err == nil {
		t.Fatal("second grant for the same grantee accepted after the migration")
	}
	if _, err := d.ExecContext(ctx, ins("dup2", "", "new@example.com", 0, "9")); err == nil {
		t.Fatal("second invite for the same e-mail accepted after the migration")
	}
}
