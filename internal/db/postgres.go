package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// PostgreSQL support.
//
// The store is written once, in SQL both databases understand, with "?"
// placeholders and SQLite's transaction semantics in mind. The wrapper below
// sits between database/sql and the pgx driver and keeps those assumptions
// true on PostgreSQL, for every user of the *sql.DB (store, migrations, jobs,
// tests):
//
//   - every statement goes through Rebind ("?" becomes "$n");
//   - a Go bool argument is sent as 0 or 1, because booleans are INTEGER
//     columns in both schemas;
//   - one writer at a time. SQLite takes the database write lock at BEGIN
//     (BEGIN IMMEDIATE) and for every write outside a transaction, and the
//     store's read-then-write transactions rely on it (quota re-checks, the
//     last-Owner count, key rotation, RequireStamp, ...). Here every
//     transaction takes a transaction-scoped advisory lock first, and a
//     writing statement outside a transaction runs in a short transaction
//     that takes the same lock. Readers are never blocked, as with SQLite's
//     WAL mode.
//
// The lock is keyed by the schema (current_schema()), so instances or tests
// that use different schemas of one database do not wait for each other.

// writerLockSQL takes the writer lock of the current schema until the end
// of the transaction. lockClass namespaces wardend's advisory locks.
const writerLockSQL = `SELECT pg_advisory_xact_lock(2013265920, hashtext(current_schema()))`

// PostgresOptions are the pool and start-up settings of OpenPostgres.
type PostgresOptions struct {
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	// StartupTimeout bounds how long OpenPostgres waits for the database to
	// accept connections (a database that starts together with wardend).
	StartupTimeout time.Duration
	Log            *slog.Logger
}

// sslModes are the values libpq and pgx accept for sslmode.
var sslModes = map[string]bool{"disable": true, "allow": true, "prefer": true, "require": true, "verify-ca": true, "verify-full": true}

// ParsePostgresURL validates a postgres:// or postgresql:// URL and returns
// the pgx configuration. Errors never contain the URL: it holds the password.
func ParsePostgresURL(raw string) (*pgx.ConnConfig, error) {
	const form = "postgresql://user:password@host:5432/dbname?sslmode=verify-full" //nolint:gosec // G101: the format, not a credential
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
		return nil, fmt.Errorf("not a valid PostgreSQL URL (expected %s)", form)
	}
	if m := u.Query().Get("sslmode"); m != "" && !sslModes[m] {
		return nil, errors.New("sslmode must be one of disable, allow, prefer, require, verify-ca, verify-full")
	}
	cfg, err := pgx.ParseConfig(raw)
	if err != nil {
		// pgx's message quotes the connection string; do not pass it on.
		return nil, fmt.Errorf("not a valid PostgreSQL URL (expected %s)", form)
	}
	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = map[string]string{}
	}
	if _, ok := cfg.RuntimeParams["application_name"]; !ok {
		cfg.RuntimeParams["application_name"] = "wardend"
	}
	// The writer lock waits at most as long as SQLite's busy timeout.
	if _, ok := cfg.RuntimeParams["lock_timeout"]; !ok {
		cfg.RuntimeParams["lock_timeout"] = "10s"
	}
	return cfg, nil
}

// OpenPostgres connects to the PostgreSQL database at rawURL, waits up to
// o.StartupTimeout for it to accept connections, and applies all pending
// migrations.
func OpenPostgres(ctx context.Context, rawURL string, o PostgresOptions) (*sql.DB, error) {
	cfg, err := ParsePostgresURL(rawURL)
	if err != nil {
		return nil, fmt.Errorf("WARDEND_DATABASE_URL: %w", err)
	}
	log := o.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	d := sql.OpenDB(&pgConnector{inner: stdlib.GetConnector(*cfg)})
	if o.MaxOpenConns > 0 {
		d.SetMaxOpenConns(o.MaxOpenConns)
	}
	d.SetMaxIdleConns(o.MaxIdleConns)
	d.SetConnMaxLifetime(o.ConnMaxLifetime)
	d.SetConnMaxIdleTime(5 * time.Minute)

	if err := waitForPostgres(ctx, d, o.StartupTimeout, log, cfg.Host, cfg.Database); err != nil {
		d.Close()
		return nil, err
	}
	if err := Migrate(ctx, d); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// waitForPostgres pings until the database answers. Connection errors (no
// route, refused, the server still starting) are retried with backoff until
// timeout; errors that only a configuration change fixes (wrong password,
// unknown role or database) end the wait at once.
func waitForPostgres(ctx context.Context, d *sql.DB, timeout time.Duration, log *slog.Logger, host, dbname string) error {
	deadline := time.Now().Add(timeout)
	backoff := 500 * time.Millisecond
	for attempt := 1; ; attempt++ {
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := d.PingContext(pctx)
		cancel()
		if err == nil {
			if attempt > 1 {
				log.Info("database reachable", "attempt", attempt)
			}
			return nil
		}
		if !retryableConnectError(err) {
			return fmt.Errorf("connect to PostgreSQL (host %s, database %s): %w", host, dbname, err)
		}
		left := time.Until(deadline)
		if ctx.Err() != nil || left <= 0 {
			return fmt.Errorf("PostgreSQL (host %s, database %s) not reachable after %s (WARDEND_DATABASE_STARTUP_TIMEOUT): %w",
				host, dbname, timeout, err)
		}
		wait := min(backoff, left)
		log.Warn("database not reachable yet, retrying", "host", host, "database", dbname, "attempt", attempt,
			"retry_in", wait.String(), "err", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		backoff = min(backoff*2, 10*time.Second)
	}
}

func retryableConnectError(err error) bool {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		// 28: invalid authorization (password, role, pg_hba); 3D000: unknown database.
		return !strings.HasPrefix(pe.Code, "28") && pe.Code != "3D000"
	}
	return true
}

// IsUniqueViolation reports whether err is a PostgreSQL unique or primary
// key violation (SQLSTATE 23505).
func IsUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// pgDriver marks a *sql.DB opened by OpenPostgres (see DialectOf). It cannot
// open connections by name.
type pgDriver struct{}

func (pgDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("db: open PostgreSQL with db.OpenPostgres")
}

type pgConnector struct{ inner driver.Connector }

func (c *pgConnector) Driver() driver.Driver { return pgDriver{} }

func (c *pgConnector) Connect(ctx context.Context) (driver.Conn, error) {
	cn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	sc, ok := cn.(*stdlib.Conn)
	if !ok {
		_ = cn.Close()
		return nil, fmt.Errorf("db: unexpected pgx connection type %T", cn)
	}
	return &pgConn{inner: sc}, nil
}

// pgConn wraps one pgx connection. database/sql uses a connection from one
// goroutine at a time, so inTx needs no lock.
type pgConn struct {
	inner *stdlib.Conn
	inTx  bool
}

var (
	_ driver.ConnBeginTx        = (*pgConn)(nil)
	_ driver.ExecerContext      = (*pgConn)(nil)
	_ driver.QueryerContext     = (*pgConn)(nil)
	_ driver.Pinger             = (*pgConn)(nil)
	_ driver.NamedValueChecker  = (*pgConn)(nil)
	_ driver.SessionResetter    = (*pgConn)(nil)
	_ driver.ConnPrepareContext = (*pgConn)(nil)
)

// Prepared statements would bypass the writer lock; nothing uses them.
var errNoPrepare = errors.New("db: prepared statements are not supported on PostgreSQL")

func (c *pgConn) Prepare(string) (driver.Stmt, error) { return nil, errNoPrepare }
func (c *pgConn) PrepareContext(context.Context, string) (driver.Stmt, error) {
	return nil, errNoPrepare
}
func (c *pgConn) Close() error                           { return c.inner.Close() }
func (c *pgConn) Ping(ctx context.Context) error         { return c.inner.Ping(ctx) }
func (c *pgConn) ResetSession(ctx context.Context) error { return c.inner.ResetSession(ctx) }

func (c *pgConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

// BeginTx starts a transaction that holds the writer lock (unless it is
// read-only), like SQLite's BEGIN IMMEDIATE.
func (c *pgConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.inner.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	if !opts.ReadOnly {
		if _, err := c.inner.ExecContext(ctx, writerLockSQL, nil); err != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("take writer lock: %w", err)
		}
	}
	c.inTx = true
	return &pgTx{inner: tx, c: c}, nil
}

type pgTx struct {
	inner driver.Tx
	c     *pgConn
}

func (t *pgTx) Commit() error {
	t.c.inTx = false
	return t.inner.Commit()
}

func (t *pgTx) Rollback() error {
	t.c.inTx = false
	return t.inner.Rollback()
}

// CheckNamedValue sends booleans as integers; pgx takes everything else as is.
func (c *pgConn) CheckNamedValue(nv *driver.NamedValue) error {
	v := nv.Value
	if vr, ok := v.(driver.Valuer); ok {
		if x, err := vr.Value(); err == nil {
			if b, isBool := x.(bool); isBool {
				v = b
			}
		}
	}
	switch b := v.(type) {
	case bool:
		nv.Value = boolInt(b)
	case *bool:
		if b == nil {
			nv.Value = nil
		} else {
			nv.Value = boolInt(*b)
		}
	}
	return nil
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func (c *pgConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	query = Rebind(query)
	if c.inTx {
		return c.inner.ExecContext(ctx, query, args)
	}
	var res driver.Result
	err := c.locked(ctx, func() error {
		var err error
		res, err = c.inner.ExecContext(ctx, query, args)
		return err
	})
	return res, err
}

func (c *pgConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	query = Rebind(query)
	if c.inTx || !isWrite(query) {
		return c.inner.QueryContext(ctx, query, args)
	}
	// A write with RETURNING outside a transaction: run it under the lock
	// and hand back the rows read before the commit.
	var out *bufferedRows
	err := c.locked(ctx, func() error {
		rows, err := c.inner.QueryContext(ctx, query, args)
		if err != nil {
			return err
		}
		out, err = buffer(rows)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// locked runs fn in a transaction that holds the writer lock.
func (c *pgConn) locked(ctx context.Context, fn func() error) error {
	tx, err := c.BeginTx(ctx, driver.TxOptions{})
	if err != nil {
		return err
	}
	if err := fn(); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// isWrite reports whether a statement changes data (its first keyword).
func isWrite(q string) bool {
	q = strings.TrimLeft(q, " \t\r\n(")
	end := strings.IndexAny(q, " \t\r\n(")
	if end < 0 {
		end = len(q)
	}
	switch strings.ToUpper(q[:end]) {
	case "INSERT", "UPDATE", "DELETE", "MERGE":
		return true
	}
	return false
}

type bufferedRows struct {
	cols []string
	rows [][]driver.Value
}

func buffer(r driver.Rows) (*bufferedRows, error) {
	defer r.Close()
	b := &bufferedRows{cols: r.Columns()}
	for {
		row := make([]driver.Value, len(b.cols))
		if err := r.Next(row); err != nil {
			if errors.Is(err, io.EOF) {
				return b, nil
			}
			return nil, err
		}
		for i, v := range row {
			if bs, ok := v.([]byte); ok {
				row[i] = append([]byte(nil), bs...)
			}
		}
		b.rows = append(b.rows, row)
	}
}

func (b *bufferedRows) Columns() []string { return b.cols }
func (b *bufferedRows) Close() error      { return nil }
func (b *bufferedRows) Next(dest []driver.Value) error {
	if len(b.rows) == 0 {
		return io.EOF
	}
	copy(dest, b.rows[0])
	b.rows = b.rows[1:]
	return nil
}
