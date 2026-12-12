package db_test

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/db"
	"github.com/JanWelker/wardend/internal/db/dbtest"
)

// openWith opens a fresh PostgreSQL schema with extra URL query parameters.
func openWith(t *testing.T, extra url.Values) *sql.DB {
	t.Helper()
	if !dbtest.Postgres() {
		t.Skip("PostgreSQL only")
	}
	u, err := url.Parse(dbtest.SchemaURL(t))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	for k, v := range extra {
		q[k] = v
	}
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	d, err := db.OpenPostgres(context.Background(), u.String(), db.PostgresOptions{MaxOpenConns: 8, MaxIdleConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if _, err := d.Exec(`CREATE TABLE quota_probe (id TEXT NOT NULL PRIMARY KEY, owner TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	return d
}

// quotaRace runs four "count, then insert if none" transactions at once,
// the shape of every quota and at-most-one check, and returns the rows.
func quotaRace(t *testing.T, d *sql.DB) int {
	t.Helper()
	ctx := context.Background()
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	overlap := rendezvous(4, 100*time.Millisecond)
	for _, id := range []string{"a", "b", "c", "d"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- func() error {
				tx, err := d.BeginTx(ctx, nil)
				if err != nil {
					return err
				}
				defer func() { _ = tx.Rollback() }()
				var n int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM quota_probe WHERE owner=?`, "alice").Scan(&n); err != nil {
					return err
				}
				overlap() // see rendezvous: all four between count and insert, unless the lock serialises them
				if n > 0 {
					return nil
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO quota_probe (id, owner) VALUES (?, ?)`, id, "alice"); err != nil {
					return err
				}
				return tx.Commit()
			}()
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT COUNT(*) FROM quota_probe`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A session default of REPEATABLE READ (here through the startup options,
// as PGOPTIONS or ALTER ROLE ... SET would set it) must not change the
// isolation of wardend's transactions: under it the writer lock statement
// would fix the snapshot before the lock is granted, and the quota below
// would let all four transactions insert.
func TestHostileIsolationDefaultIgnored(t *testing.T) {
	for _, level := range []string{"repeatable read", "serializable"} {
		t.Run(level, func(t *testing.T) {
			d := openWith(t, url.Values{"options": {"-c default_transaction_isolation=" + strings.ReplaceAll(level, " ", `\ `)}})
			var def string
			if err := d.QueryRow(`SHOW default_transaction_isolation`).Scan(&def); err != nil {
				t.Fatal(err)
			}
			tx, err := d.Begin()
			if err != nil {
				t.Fatal(err)
			}
			var in string
			if err := tx.QueryRow(`SHOW transaction_isolation`).Scan(&in); err != nil {
				t.Fatal(err)
			}
			_ = tx.Rollback()
			t.Logf("session default %q, transaction %q", def, in)
			if in != "read committed" {
				t.Errorf("transaction isolation %q, want read committed", in)
			}
			if n := quotaRace(t, d); n != 1 {
				t.Fatalf("%d rows under a quota of 1", n)
			}
		})
	}
}

func TestIsolationLevelsRefused(t *testing.T) {
	d := openWith(t, nil)
	for _, l := range []sql.IsolationLevel{sql.LevelRepeatableRead, sql.LevelSerializable, sql.LevelSnapshot} {
		if tx, err := d.BeginTx(context.Background(), &sql.TxOptions{Isolation: l}); err == nil {
			_ = tx.Rollback()
			t.Errorf("BeginTx with %v succeeded", l)
		}
	}
	if _, err := db.ParsePostgresURL("postgres://u@db.example.com/w?default_transaction_isolation=serializable"); err == nil {
		t.Error("a URL setting default_transaction_isolation was accepted")
	}
}

// A transaction whose client stopped talking (a killed pod, a lost network)
// must not hold the writer lock, and with it every write, for long: the
// server ends it after idle_in_transaction_session_timeout. Shortened here.
func TestAbandonedTransactionReleasesWriterLock(t *testing.T) {
	d := openWith(t, url.Values{"idle_in_transaction_session_timeout": {"500ms"}})
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil) // holds the lock, then goes silent
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }() // the server has ended it by then
	start := time.Now()
	if _, err := d.ExecContext(ctx, `INSERT INTO quota_probe (id, owner) VALUES ('x', 'bob')`); err != nil {
		t.Fatalf("write after an abandoned transaction: %v", err)
	}
	if waited := time.Since(start); waited > 5*time.Second {
		t.Fatalf("waited %s", waited)
	}
}

func TestSessionDefaults(t *testing.T) {
	d := openWith(t, nil)
	for k, want := range map[string]string{
		"idle_in_transaction_session_timeout": "1min",
		"statement_timeout":                   "5min",
		"lock_timeout":                        "10s",
		"tcp_keepalives_idle":                 "30",
		"tcp_keepalives_interval":             "10",
		"tcp_keepalives_count":                "3",
		"tcp_user_timeout":                    "1min",
		"default_transaction_isolation":       "read committed",
	} {
		var got string
		if err := d.QueryRow(`SELECT current_setting(?)`, k).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want && (k != "tcp_user_timeout" || got != "60000") { // shown in ms or rounded

			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

// Text PostgreSQL cannot hold is refused before it reaches the server, with
// an error the HTTP layer answers with 400.
func TestUnstorableTextRefused(t *testing.T) {
	d := openWith(t, nil)
	for _, s := range []string{"a\x00b", "a\xffb"} {
		_, err := d.Exec(`INSERT INTO quota_probe (id, owner) VALUES (?, 'x')`, s)
		if !errors.Is(err, db.ErrUnstorableText) {
			t.Errorf("%q: err = %v, want ErrUnstorableText", s, err)
		}
		p := s
		_, err = d.Exec(`INSERT INTO quota_probe (id, owner) VALUES ('p', ?)`, &p)
		if !errors.Is(err, db.ErrUnstorableText) {
			t.Errorf("*%q: err = %v, want ErrUnstorableText", s, err)
		}
	}
}

// drain runs q through Query and reads all its rows.
func drain(ctx context.Context, d *sql.DB, q string) error {
	rows, err := d.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
	}
	return rows.Err()
}

// Writes sent through Query outside a transaction, in any shape, wait for
// the writer lock.
func TestQueryWritesTakeWriterLock(t *testing.T) {
	d := openWith(t, nil)
	ctx := context.Background()
	if _, err := d.Exec(`INSERT INTO quota_probe (id, owner) VALUES ('r1','a'), ('r2','a'), ('r3','a')`); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`WITH x AS (DELETE FROM quota_probe WHERE id='r1' RETURNING id) SELECT COUNT(*) FROM x`,
		`/* comment */ DELETE FROM quota_probe WHERE id='r2' RETURNING 1`,
		"-- comment\nUPDATE quota_probe SET owner='b' WHERE id='r3' RETURNING 1",
	} {
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- drain(ctx, d, q) }()
		select {
		case err := <-done:
			t.Errorf("finished while a writer transaction was open (err %v): %s", err, q)
		case <-time.After(300 * time.Millisecond):
		}
		_ = tx.Rollback()
		if err := <-done; err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
}
