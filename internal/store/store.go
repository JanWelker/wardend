// Package store holds every SQL query. Each entity has its own file with
// methods on *Store; feature modules add their own internal/store/<entity>.go.
//
// Pattern for a new entity file (see users.go and devices.go):
//
//   - a const column list and a scanX(row scanner) (*model.X, error) helper,
//   - methods taking ctx first, using s.q (works inside and outside a
//     transaction), parameterised SQL only ("?" placeholders, never string
//     concatenation of request data),
//   - SQL that SQLite and PostgreSQL both run unchanged (see dialect.go for
//     the few places where they differ),
//   - Get* methods return ErrNotFound when no row matches,
//   - timestamps written with tv/ntv and read with ts/nts.
//
// Multi-statement changes run inside Store.Tx.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/JanWelker/wardend/internal/db"
)

// ErrNotFound is returned by Get methods when no row matches.
var ErrNotFound = errors.New("not found")

// ErrStale is returned by UpdateUser when the row changed after it was read.
var ErrStale = errors.New("stale user row")

// ErrConflict is returned when a unique constraint would be violated.
var ErrConflict = errors.New("conflict")

type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Store wraps the database. A Store obtained inside Tx runs every query in
// that transaction.
type Store struct {
	db      *sql.DB
	q       querier
	inTx    bool
	dialect db.Dialect
	gate    *db.WriterGate
}

// New returns a Store over d, a database opened by db.Open or db.OpenPostgres.
func New(d *sql.DB) *Store {
	g := db.WriterGateOf(d)
	return &Store{db: d, q: &stmts{inner: d, db: d, gate: g}, dialect: db.DialectOf(d), gate: g}
}

// stmts runs the Store's statements. Outside a transaction on PostgreSQL a
// write takes the writer gate (db.WriterGate) before it asks the pool for a
// connection; reads never do. It also reports every statement to the
// observer of the database (ObserveStatements).
type stmts struct {
	inner querier
	db    *sql.DB
	gate  *db.WriterGate // nil inside a transaction (Tx holds it) and on SQLite
}

func (q *stmts) enter(ctx context.Context, query string, write bool) (func(), error) {
	if o, ok := observers.Load(q.db); ok {
		if fn, ok := o.(*func(string)); ok {
			(*fn)(query)
		}
	}
	if q.gate == nil || !write {
		return func() {}, nil
	}
	return q.gate.Acquire(ctx)
}

func (q *stmts) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	release, err := q.enter(ctx, query, true)
	if err != nil {
		return nil, err
	}
	defer release()
	return q.inner.ExecContext(ctx, query, args...)
}

// QueryContext of a write releases the gate when it returns: the driver ran
// the statement in its own transaction and buffered the rows (db.pgConn).
func (q *stmts) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	release, err := q.enter(ctx, query, db.IsWrite(query))
	if err != nil {
		return nil, err
	}
	defer release()
	return q.inner.QueryContext(ctx, query, args...) //nolint:sqlclosecheck // the caller closes the rows
}

// QueryRowContext runs the query at once (database/sql), so the gate of a
// write is released when it returns, like QueryContext. A *sql.Row cannot
// carry the gate's error: when the gate times out the statement goes on to
// the advisory lock, which has its own lock_timeout (a context that ended
// fails it there).
func (q *stmts) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	release, err := q.enter(ctx, query, db.IsWrite(query))
	if err == nil {
		defer release()
	}
	return q.inner.QueryRowContext(ctx, query, args...)
}

// observers holds the statement observer of each database (ObserveStatements).
var observers sync.Map // *sql.DB -> *func(query string)

// ObserveStatements calls fn with the text of every statement a Store over
// this database runs from now on, inside transactions too, until stop is
// called. One observer per database; for tests that count round trips.
func (s *Store) ObserveStatements(fn func(query string)) (stop func()) {
	observers.Store(s.db, &fn)
	return func() { observers.Delete(s.db) }
}

// Dialect returns the database the store runs on.
func (s *Store) Dialect() db.Dialect { return s.dialect }

// DB returns the underlying database handle.
func (s *Store) DB() *sql.DB { return s.db }

// Tx runs fn in a transaction that holds the database's write lock from the
// start (SQLite: BEGIN IMMEDIATE; PostgreSQL: the writer lock of
// db.OpenPostgres), so what fn reads cannot change before it commits. The
// transaction commits when fn returns nil and rolls back otherwise. Nested
// calls reuse the outer transaction. On PostgreSQL a failed statement ends
// the transaction: return its error, never carry on after it.
func (s *Store) Tx(ctx context.Context, fn func(tx *Store) error) error {
	if s.inTx {
		return fn(s)
	}
	if s.gate != nil {
		// Before the pool hands out a connection: see db.WriterGate.
		release, err := s.gate.Acquire(ctx)
		if err != nil {
			return fmt.Errorf("begin tx: %w", err)
		}
		defer release() // runs after the Rollback below
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit; the error of a rollback after a failure is not actionable
	if err := fn(&Store{db: s.db, q: &stmts{inner: tx, db: s.db}, inTx: true, dialect: s.dialect}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

// exec runs a statement and maps unique violations to ErrConflict.
func (s *Store) exec(ctx context.Context, query string, args ...any) (int64, error) {
	res, err := s.q.ExecContext(ctx, query, args...)
	if err != nil {
		if isUniqueViolation(err) {
			return 0, fmt.Errorf("%w: %w", ErrConflict, err)
		}
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func isUniqueViolation(err error) bool {
	if db.IsUniqueViolation(err) {
		return true
	}
	// modernc reports "constraint failed: UNIQUE constraint failed: ..." (code 2067)
	// or a PRIMARY KEY violation (code 1555).
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "PRIMARY KEY constraint failed") ||
		strings.Contains(msg, "(2067)") || strings.Contains(msg, "(1555)")
}

// rowScanner is satisfied by *sql.Row and *sql.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

// TimeFormat is the storage and wire format for timestamps: RFC 3339 in UTC
// with fixed microsecond precision, so text order equals time order.
const TimeFormat = "2006-01-02T15:04:05.000000Z"

// FormatTime renders t in TimeFormat.
func FormatTime(t time.Time) string { return t.UTC().Format(TimeFormat) }

// tv converts a time for a query argument.
func tv(t time.Time) string { return FormatTime(t) }

// ntv converts an optional time for a query argument.
func ntv(t *time.Time) any {
	if t == nil {
		return nil
	}
	return FormatTime(*t)
}

func parseTime(v any) (time.Time, error) {
	switch x := v.(type) {
	case string:
		return time.Parse(time.RFC3339Nano, x)
	case []byte:
		return time.Parse(time.RFC3339Nano, string(x))
	case time.Time:
		return x.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("cannot scan %T into time", v)
}

type timeScanner struct{ dst *time.Time }

func (s timeScanner) Scan(v any) error {
	if v == nil {
		return errors.New("NULL in non-null time column")
	}
	t, err := parseTime(v)
	if err != nil {
		return err
	}
	*s.dst = t.UTC()
	return nil
}

type nullTimeScanner struct{ dst **time.Time }

func (s nullTimeScanner) Scan(v any) error {
	if v == nil {
		*s.dst = nil
		return nil
	}
	t, err := parseTime(v)
	if err != nil {
		return err
	}
	t = t.UTC()
	*s.dst = &t
	return nil
}

// ts scans a NOT NULL time column.
func ts(t *time.Time) sql.Scanner { return timeScanner{t} }

// nts scans a nullable time column.
func nts(t **time.Time) sql.Scanner { return nullTimeScanner{t} }

// notFound maps sql.ErrNoRows to ErrNotFound.
func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// collect runs a query and scans every row with scan.
func collect[T any](ctx context.Context, s *Store, scan func(rowScanner) (*T, error), query string, args ...any) ([]*T, error) {
	rows, err := s.q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
