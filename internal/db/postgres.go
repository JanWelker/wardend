package db

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
//     WAL mode. The store queues its writers in the process first
//     (WriterGate), so waiting writers do not hold pool connections.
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
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, fmt.Errorf("not a valid PostgreSQL URL (expected %s)", form)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("not a valid PostgreSQL URL (expected %s)", form)
	}
	// pgx reads the URL with its own parser, which takes the last of repeated
	// parameters and reads ssl=true as sslmode=require. A URL that two
	// parsers could read differently is refused, so the decisions below and
	// the connection pgx makes agree; the TLS check itself reads pgx's result.
	for k, v := range q {
		if len(v) != 1 {
			return nil, fmt.Errorf("the URL parameter %q is given more than once", k)
		}
	}
	if _, ok := q["ssl"]; ok {
		return nil, errors.New("the URL parameter ssl is not supported; use sslmode=verify-full")
	}
	if m, ok := q["sslmode"]; ok && !sslModes[m[0]] {
		return nil, errors.New("sslmode must be one of disable, allow, prefer, require, verify-ca, verify-full")
	}
	if m := os.Getenv("PGSSLMODE"); m != "" && !sslModes[m] {
		return nil, errors.New("PGSSLMODE must be one of disable, allow, prefer, require, verify-ca, verify-full")
	}
	if _, ok := q["sslmode"]; !ok && os.Getenv("PGSSLMODE") == "" {
		// Neither the URL nor PGSSLMODE chose: verify the server, never
		// libpq's "prefer" (unverified, silently plaintext). Plaintext
		// needs an explicit sslmode=disable. The parameter is appended to
		// the URL as written: re-encoding the query would change other
		// values (url.Values writes a space as "+", which pgx keeps). It
		// also overrides an sslmode from a service file, which fails closed.
		switch {
		case strings.HasSuffix(raw, "?") || strings.HasSuffix(raw, "&"):
		case strings.Contains(raw, "?"):
			raw += "&"
		default:
			raw += "?"
		}
		raw += "sslmode=verify-full"
	}
	cfg, err := pgx.ParseConfig(raw)
	if err != nil {
		// pgx's message quotes the connection string; do not pass it on.
		return nil, fmt.Errorf("not a valid PostgreSQL URL (expected %s)", form)
	}
	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = map[string]string{}
	}
	if v, ok := cfg.RuntimeParams["default_transaction_isolation"]; ok && !strings.EqualFold(v, "read committed") {
		// The writer lock depends on READ COMMITTED (see BeginTx). Read
		// from pgx's result, so a service file is covered as well.
		return nil, errors.New("default_transaction_isolation must be left unset (wardend uses READ COMMITTED)")
	}
	for k, v := range sessionDefaults {
		if _, ok := cfg.RuntimeParams[k]; !ok {
			cfg.RuntimeParams[k] = v
		}
	}
	// Belt and braces for BeginTx, which names the level on every BEGIN:
	// a session default from ALTER ROLE/DATABASE or PGOPTIONS is replaced.
	cfg.RuntimeParams["default_transaction_isolation"] = "read committed"
	// The client side of the dead-peer detection: the server's keepalives
	// (sessionDefaults) free the writer lock of a vanished client, these
	// make a vanished server fail our statements instead of hanging.
	dialer := &net.Dialer{KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 30 * time.Second,
		Interval: 10 * time.Second, Count: 3}}
	cfg.DialFunc = dialer.DialContext
	return cfg, nil
}

// sessionDefaults are set on every connection unless the URL sets them.
//
//   - lock_timeout: the writer lock waits at most as long as SQLite's busy
//     timeout.
//   - idle_in_transaction_session_timeout: a transaction whose client went
//     away (pod killed, network lost) holds the writer lock, and with it
//     every write of the server, until it ends. No wardend transaction is
//     idle for anywhere near a minute; the server closes such a session.
//   - tcp_keepalives_* and tcp_user_timeout: the server notices a dead
//     client connection within about a minute instead of the operating
//     system's default of over two hours.
//   - statement_timeout: no single statement of wardend runs for minutes;
//     one that does is stopped instead of holding the lock (migrations lift
//     it, see applyOne).
var sessionDefaults = map[string]string{
	"application_name":                    "wardend",
	"lock_timeout":                        "10s",
	"idle_in_transaction_session_timeout": "60s",
	"statement_timeout":                   "5min",
	"tcp_keepalives_idle":                 "30",
	"tcp_keepalives_interval":             "10",
	"tcp_keepalives_count":                "3",
	"tcp_user_timeout":                    "60000",
}

// UnverifiedHosts lists the hosts of cfg that wardend would reach in
// plaintext or over TLS without a certificate check, for the first attempt or
// any fallback (several hosts, sslmode=prefer or allow). It reads the TLS
// configuration pgx built, not the URL text, so every way of setting the
// mode (URL, PGSSLMODE, service file, sslrootcert) is judged by what is used.
// Local hosts (loopback addresses, localhost, unix sockets) are left out.
func UnverifiedHosts(cfg *pgx.ConnConfig) []string {
	var out []string
	seen := map[string]bool{}
	check := func(host string, port uint16, t *tls.Config) {
		verified := t != nil && (!t.InsecureSkipVerify || t.VerifyPeerCertificate != nil) // verify-ca checks the chain itself
		key := net.JoinHostPort(host, strconv.Itoa(int(port)))
		if verified || loopback(host) || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, key)
	}
	check(cfg.Host, cfg.Port, cfg.TLSConfig)
	for _, f := range cfg.Fallbacks {
		check(f.Host, f.Port, f.TLSConfig)
	}
	return out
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
		log = slog.New(slog.DiscardHandler)
	}
	if hosts := UnverifiedHosts(cfg); len(hosts) > 0 {
		log.Warn("the database connection is not verified TLS: the database password and vault data can be read or changed on the network. Use sslmode=verify-full",
			"hosts", strings.Join(hosts, ","))
	}
	wait, ok := pgDuration(cfg.RuntimeParams["lock_timeout"])
	if !ok {
		wait = defaultLockTimeout
	}
	d := sql.OpenDB(&pgConnector{inner: stdlib.GetConnector(*cfg), gate: newWriterGate(wait)})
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

// loopback reports whether host is this machine (a plaintext connection
// to it does not cross a network).
func loopback(host string) bool {
	if host == "localhost" || strings.HasPrefix(host, "/") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// retryableConnectError reports whether a failed connection attempt may
// succeed later without a configuration change (the server is starting or
// unreachable). Authentication (class 28), an unknown database (3D000),
// invalid parameters or settings (classes 22 and 42) and TLS certificate
// errors end the wait at once.
func retryableConnectError(err error) bool {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		for _, c := range []string{"28", "22", "42"} {
			if strings.HasPrefix(pe.Code, c) {
				return false
			}
		}
		return pe.Code != "3D000"
	}
	var (
		unknownAuthority x509.UnknownAuthorityError
		hostname         x509.HostnameError
		invalid          x509.CertificateInvalidError
		verify           *tls.CertificateVerificationError
	)
	if errors.As(err, &unknownAuthority) || errors.As(err, &hostname) || errors.As(err, &invalid) || errors.As(err, &verify) {
		return false
	}
	// pgx reports a server that refuses TLS (sslmode=require or stronger
	// against a server without TLS) as a plain error.
	return !strings.Contains(err.Error(), "server refused TLS connection")
}

// IsUniqueViolation reports whether err is a PostgreSQL unique or primary
// key violation (SQLSTATE 23505).
func IsUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// pgDriver marks a *sql.DB opened by OpenPostgres (see DialectOf) and
// carries its writer gate (WriterGateOf). It cannot open connections by
// name.
type pgDriver struct{ gate *WriterGate }

func (pgDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("db: open PostgreSQL with db.OpenPostgres")
}

type pgConnector struct {
	inner driver.Connector
	gate  *WriterGate
}

func (c *pgConnector) Driver() driver.Driver { return pgDriver{gate: c.gate} }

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

// Begin is required by driver.Conn but never called: database/sql uses
// BeginTx. It refuses instead of taking the writer lock without a context,
// which could wait forever on a stuck lock.
func (c *pgConn) Begin() (driver.Tx, error) {
	return nil, errBeginWithoutContext
}

var errBeginWithoutContext = errors.New("db: Begin without a context is not supported, use BeginTx")

// BeginTx starts a transaction that holds the writer lock (unless it is
// read-only), like SQLite's BEGIN IMMEDIATE.
//
// The isolation level is always READ COMMITTED, named on the BEGIN so no
// session default (URL, ALTER ROLE/DATABASE, PGOPTIONS) can change it.
// Under REPEATABLE READ or SERIALIZABLE the lock statement would fix the
// transaction's snapshot before the lock is granted, and every read after
// it would miss what the previous writer committed: quotas, owner counts
// and stamp checks would decide on stale data. Under READ COMMITTED each
// statement after the lock sees every earlier commit.
func (c *pgConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	switch sql.IsolationLevel(opts.Isolation) {
	case sql.LevelDefault, sql.LevelReadCommitted:
		opts.Isolation = driver.IsolationLevel(sql.LevelReadCommitted)
	default:
		return nil, fmt.Errorf("db: isolation level %v is not supported on PostgreSQL (the writer lock needs READ COMMITTED)",
			sql.IsolationLevel(opts.Isolation))
	}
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

// ErrUnstorableText is returned for a string argument PostgreSQL text cannot
// hold (a NUL character or invalid UTF-8). The HTTP layer refuses such
// input first (httpx.DecodeJSON, DecodeForm); this is the backstop for
// anything else (headers, multipart fields), and httpx.WriteError answers
// it with 400 instead of 500.
var ErrUnstorableText = errors.New("db: text with a NUL character or invalid UTF-8")

// CheckNamedValue sends booleans as integers and refuses unstorable text;
// pgx takes everything else as is.
func (c *pgConn) CheckNamedValue(nv *driver.NamedValue) error {
	switch s := nv.Value.(type) {
	case string:
		if !storable(s) {
			return ErrUnstorableText
		}
	case *string:
		if s != nil && !storable(*s) {
			return ErrUnstorableText
		}
	}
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

func storable(s string) bool { return strings.IndexByte(s, 0) < 0 && utf8.ValidString(s) }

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

// isWrite reports whether a statement may change data, judged by its first
// keyword after comments. It fails closed: only SELECT, SHOW, VALUES and
// TABLE count as reads, so a data-modifying WITH, an EXPLAIN ANALYZE or
// anything unknown takes the writer lock.
func isWrite(q string) bool {
	for {
		q = strings.TrimLeft(q, " \t\r\n(")
		switch {
		case strings.HasPrefix(q, "--"):
			i := strings.IndexByte(q, '\n')
			if i < 0 {
				return true // only a comment: let the server decide, under the lock
			}
			q = q[i+1:]
			continue
		case strings.HasPrefix(q, "/*"):
			i := strings.Index(q, "*/")
			if i < 0 {
				return true
			}
			q = q[i+2:]
			continue
		}
		break
	}
	end := strings.IndexAny(q, " \t\r\n(;")
	if end < 0 {
		end = len(q)
	}
	switch strings.ToUpper(q[:end]) {
	case "SELECT", "SHOW", "VALUES", "TABLE":
		return false
	}
	return true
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
