package db_test

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/db"
	"github.com/JanWelker/wardend/internal/db/dbtest"
)

// The guarantees the store relies on, checked on the dialect under test
// (SQLite by default, PostgreSQL with WARDEND_TEST_DATABASE_URL).

func probe(t *testing.T) *sql.DB {
	t.Helper()
	d := dbtest.Open(t)
	if _, err := d.Exec(`CREATE TABLE lock_probe (id INTEGER NOT NULL PRIMARY KEY, x INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO lock_probe (id, x) VALUES (1, 0)`); err != nil {
		t.Fatal(err)
	}
	return d
}

// rendezvous returns a function each of n transactions calls between its read
// and its write. It returns as soon as all n have arrived, or after wait if
// they cannot all be inside a transaction at once, which is the case exactly
// when the writer lock serialises them. With a broken lock the overlap the
// lost update needs is therefore guaranteed instead of hoped for, and with a
// working lock the cost is the bounded wait per transaction.
func rendezvous(n int, wait time.Duration) func() {
	var arrived atomic.Int32
	all := make(chan struct{})
	return func() {
		if int(arrived.Add(1)) == n {
			close(all)
		}
		select {
		case <-all:
		case <-time.After(wait):
		}
	}
}

// Read-then-write transactions never lose an update: every transaction
// holds the write lock from its start.
func TestTransactionsSerialiseReadThenWrite(t *testing.T) {
	d := probe(t)
	ctx := context.Background()
	const n = 16
	var wg sync.WaitGroup
	overlap := rendezvous(n, 2*time.Millisecond)
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tx, err := d.BeginTx(ctx, nil)
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = tx.Rollback() }()
			var x int
			if err := tx.QueryRowContext(ctx, `SELECT x FROM lock_probe WHERE id=?`, 1).Scan(&x); err != nil {
				errs <- err
				return
			}
			overlap() // all transactions inside their read-to-write window at once, if the lock allows it
			if _, err := tx.ExecContext(ctx, `UPDATE lock_probe SET x=? WHERE id=?`, x+1, 1); err != nil {
				errs <- err
				return
			}
			errs <- tx.Commit()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var x int
	if err := d.QueryRow(`SELECT x FROM lock_probe WHERE id=1`).Scan(&x); err != nil {
		t.Fatal(err)
	}
	if x != n {
		t.Fatalf("x = %d after %d read-then-write transactions: lost updates", x, n)
	}
}

// A write outside a transaction waits for a transaction that is open, so
// what the transaction read stays true until it commits.
func TestAutocommitWriteWaitsForTransaction(t *testing.T) {
	d := probe(t)
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var x int
	if err := tx.QueryRowContext(ctx, `SELECT x FROM lock_probe WHERE id=1`).Scan(&x); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := d.ExecContext(ctx, `UPDATE lock_probe SET x=x+100 WHERE id=1`)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("write outside the transaction finished while it was open (err %v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.QueryRowContext(ctx, `SELECT x FROM lock_probe WHERE id=1`).Scan(&x); err != nil || x != 0 {
		t.Fatalf("x = %d, %v inside the transaction; want 0", x, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE lock_probe SET x=x+1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT x FROM lock_probe WHERE id=1`).Scan(&x); err != nil || x != 101 {
		t.Fatalf("x = %d, %v; want 101", x, err)
	}
}

// RETURNING outside a transaction yields the rows written.
func TestReturningOutsideTransaction(t *testing.T) {
	d := probe(t)
	var x int
	if err := d.QueryRow(`UPDATE lock_probe SET x=x+5 WHERE id=? RETURNING x`, 1).Scan(&x); err != nil || x != 5 {
		t.Fatalf("x = %d, %v", x, err)
	}
	if err := d.QueryRow(`DELETE FROM lock_probe WHERE id=? RETURNING x`, 2).Scan(&x); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("delete of a missing row: %v", err)
	}
}

func insertUser(d *sql.DB, id, email string) error {
	_, err := d.Exec(`INSERT INTO users (uuid, created_at, updated_at, email, name, password_hash, salt, password_iterations,
		security_stamp, client_kdf_iter) VALUES (?, 't', 't', ?, 'n', ?, ?, 1, 's', 1)`, id, email, []byte{0}, []byte{0})
	return err
}

// Email columns compare and enforce uniqueness without regard to case
// (COLLATE NOCASE on SQLite, the nocase ICU collation on PostgreSQL).
func TestEmailCaseInsensitive(t *testing.T) {
	d := dbtest.Open(t)
	if err := insertUser(d, "u1", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := insertUser(d, "u2", "Alice@Example.COM"); err == nil {
		t.Fatal("second account differing only in case was accepted")
	}
	var id string
	if err := d.QueryRow(`SELECT uuid FROM users WHERE email=?`, "ALICE@example.com").Scan(&id); err != nil || id != "u1" {
		t.Fatalf("lookup by other case = %q, %v", id, err)
	}
	if _, err := d.Exec(`INSERT INTO invitations (email) VALUES ('bob@example.com')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO invitations (email) VALUES ('BOB@example.com')`); err == nil {
		t.Fatal("duplicate invitation differing only in case was accepted")
	}
}

// Foreign keys are enforced and cascade as declared.
func TestForeignKeysCascade(t *testing.T) {
	d := dbtest.Open(t)
	if _, err := d.Exec(`INSERT INTO folders (uuid, created_at, updated_at, user_uuid, name) VALUES ('f','t','t','nouser','n')`); err == nil {
		t.Fatal("insert with a dangling foreign key succeeded")
	}
	if err := insertUser(d, "u1", "a@example.com"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO folders (uuid, created_at, updated_at, user_uuid, name) VALUES ('f1','t','t','u1','n')`,
		`INSERT INTO organizations (uuid, name, billing_email) VALUES ('o1','o','x')`,
		`INSERT INTO collections (uuid, org_uuid, name, default_user_uuid) VALUES ('c1','o1','c','u1')`,
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	if _, err := d.Exec(`DELETE FROM users WHERE uuid='u1'`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT COUNT(*) FROM folders`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("folders after deleting the user = %d, %v (want cascade)", n, err)
	}
	var def sql.NullString
	if err := d.QueryRow(`SELECT default_user_uuid FROM collections WHERE uuid='c1'`).Scan(&def); err != nil || def.Valid {
		t.Fatalf("default_user_uuid = %v, %v (want SET NULL)", def, err)
	}
}

// A database that is not up yet is retried until the startup timeout; the
// error names the timeout and never the password.
func TestOpenPostgresRetriesUntilTimeout(t *testing.T) {
	const pw = "s3cr3t-pw"
	start := time.Now()
	_, err := db.OpenPostgres(context.Background(), "postgres://app:"+pw+"@127.0.0.1:1/app?sslmode=disable",
		db.PostgresOptions{StartupTimeout: 1500 * time.Millisecond})
	if err == nil {
		t.Fatal("connected to a closed port")
	}
	if took := time.Since(start); took < time.Second || took > 20*time.Second {
		t.Errorf("gave up after %s, want about the 1.5s timeout", took)
	}
	if !strings.Contains(err.Error(), "WARDEND_DATABASE_STARTUP_TIMEOUT") || strings.Contains(err.Error(), pw) {
		t.Fatalf("error = %v", err)
	}
}

// A configuration error (here an unknown database) is not retried.
func TestOpenPostgresConfigErrorNotRetried(t *testing.T) {
	if !dbtest.Postgres() {
		t.Skip("needs " + dbtest.EnvURL)
	}
	u, err := url.Parse(os.Getenv(dbtest.EnvURL))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/wardend_no_such_database"
	start := time.Now()
	_, err = db.OpenPostgres(context.Background(), u.String(), db.PostgresOptions{StartupTimeout: time.Minute})
	if err == nil {
		t.Fatal("opened a database that does not exist")
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("an unknown database was retried for %s", took)
	}
}

func TestDialectOf(t *testing.T) {
	if got := db.DialectOf(dbtest.Open(t)); got != dbtest.Dialect() {
		t.Fatalf("DialectOf = %s, want %s", got, dbtest.Dialect())
	}
}
