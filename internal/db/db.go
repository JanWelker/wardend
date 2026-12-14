// Package db opens the database, SQLite (default) or PostgreSQL, and applies
// the embedded migrations of that dialect.
//
// The SQLite driver is modernc.org/sqlite and the PostgreSQL driver
// github.com/jackc/pgx/v5 (both pure Go), so the binary stays CGO-free.
// Every SQLite connection runs with foreign_keys=ON, WAL journaling and a busy
// timeout; write transactions take the lock up front (BEGIN IMMEDIATE) so two
// writers never deadlock on a lock upgrade. postgres.go gives PostgreSQL the
// same one-writer semantics.
package db

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

//go:embed migrations_pg/*.sql
var pgMigrationsFS embed.FS

// Dialect is the SQL dialect of an open database.
type Dialect int

// The supported databases.
const (
	SQLite Dialect = iota
	Postgres
)

func (d Dialect) String() string {
	if d == Postgres {
		return "PostgreSQL"
	}
	return "SQLite"
}

// DialectOf returns the dialect of a database opened by Open or OpenPostgres.
func DialectOf(d *sql.DB) Dialect {
	if _, ok := d.Driver().(pgDriver); ok {
		return Postgres
	}
	return SQLite
}

// Open opens (creating if needed) the database file at path and applies all
// pending migrations.
func Open(ctx context.Context, path string) (*sql.DB, error) {
	// Before anything opens it for writing (the WAL pragma alone rewrites
	// the file header), make sure an existing file is ours.
	if err := checkSQLiteFile(ctx, path); err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Add("_pragma", "busy_timeout(10000)")
	q.Add("_pragma", "secure_delete(1)")
	q.Set("_txlock", "immediate")
	dsn := "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + q.Encode()

	d, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	d.SetMaxOpenConns(8)
	d.SetConnMaxIdleTime(5 * time.Minute)
	if err := d.PingContext(ctx); err != nil {
		d.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	var fk int
	if err := d.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		d.Close()
		return nil, fmt.Errorf("sqlite foreign_keys not enabled (err=%w)", err)
	}
	if err := Migrate(ctx, d); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// SQLiteAccounts returns the number of accounts in the SQLite database at
// path, read-only: 0 when the file does not exist or has no users table yet.
// It never creates or migrates anything.
func SQLiteAccounts(ctx context.Context, path string) (int, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	q := url.Values{}
	q.Set("mode", "ro")
	if _, err := os.Stat(path + "-wal"); errors.Is(err, os.ErrNotExist) {
		// No -wal file: no connection has the database open (in WAL mode
		// it exists while one does) and every commit is in the main file.
		// immutable reads that file without locking, so no -wal and -shm
		// files are created next to a database nobody uses any more. With
		// a -wal file present (a running server, or commits not yet
		// checkpointed) the normal read-only open reads them too.
		q.Set("immutable", "1")
	}
	q.Add("_pragma", "busy_timeout(10000)")
	d, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+"?"+q.Encode())
	if err != nil {
		return 0, err
	}
	defer d.Close()
	var tables int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='users'`).Scan(&tables); err != nil {
		return 0, fmt.Errorf("read sqlite %s: %w", path, err)
	}
	if tables == 0 {
		return 0, nil
	}
	var n int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return 0, fmt.Errorf("read sqlite %s: %w", path, err)
	}
	return n, nil
}

// Migration is one embedded SQL file.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

var migrationName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

// Migrations returns the embedded SQLite migrations sorted by version.
func Migrations() ([]Migration, error) { return loadMigrations(migrationsFS, "migrations") }

// MigrationsFor returns the embedded migrations of dialect d sorted by
// version. Both sets use the same version numbers.
func MigrationsFor(d Dialect) ([]Migration, error) {
	if d == Postgres {
		return loadMigrations(pgMigrationsFS, "migrations_pg")
	}
	return Migrations()
}

func loadMigrations(fsys fs.FS, dir string) ([]Migration, error) {
	entries, err := fs.Glob(fsys, dir+"/*.sql")
	if err != nil {
		return nil, err
	}
	var out []Migration
	seen := map[int]string{}
	for _, p := range entries {
		base := p[len(dir)+1:]
		m := migrationName.FindStringSubmatch(base)
		if m == nil {
			return nil, fmt.Errorf("migration %q: name must match NNNN_name.sql", base)
		}
		v, _ := strconv.Atoi(m[1])
		if prev, dup := seen[v]; dup {
			return nil, fmt.Errorf("migration version %04d used twice: %s and %s", v, prev, base)
		}
		seen[v] = base
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil, err
		}
		out = append(out, Migration{Version: v, Name: m[2], SQL: string(b)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

// Migrate applies every embedded migration not yet recorded in
// schema_migrations, in version order, each in its own transaction.
//
// Missing versions are applied even when a higher version is already present:
// modules own disjoint number ranges and merge independently, so a lower
// number can legitimately arrive after a higher one.
func Migrate(ctx context.Context, d *sql.DB) error {
	ms, err := MigrationsFor(DialectOf(d))
	if err != nil {
		return err
	}
	tables, err := listTables(ctx, d)
	if err != nil {
		return err
	}
	if err := checkSchemaOwner(tables, "the database"); err != nil {
		return err
	}
	return apply(ctx, d, ms)
}

// listTables returns the table names of the database (PostgreSQL: of the
// current schema), read-only.
func listTables(ctx context.Context, d *sql.DB) (map[string]bool, error) {
	q := `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\'`
	if DialectOf(d) == Postgres {
		q = `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()`
	}
	rows, err := d.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, fmt.Errorf("list tables: %w", err)
		}
		out[n] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	return out, nil
}

// ErrForeignDatabase means the database holds tables wardend did not
// create. wardend then stops before changing anything in it.
var ErrForeignDatabase = errors.New("database not created by wardend")

// checkSchemaOwner accepts a database wardend created (it has
// schema_migrations) and one without tables of the names wardend creates
// (empty, or shared with unrelated tables, which worked before). Anything
// else, typically vaultwarden's, would make the first migration fail with
// "table users already exists"; this says what it is instead.
func checkSchemaOwner(tables map[string]bool, what string) error {
	if tables["schema_migrations"] {
		return nil
	}
	clash := 0
	for _, n := range []string{"users", "devices", "ciphers", "folders", "organizations", "sends"} {
		if tables[n] {
			clash++
		}
	}
	if tables["__diesel_schema_migrations"] {
		return fmt.Errorf("%w: %s belongs to vaultwarden (it has vaultwarden's __diesel_schema_migrations table). "+
			"wardend cannot use or convert a vaultwarden database and has not changed it. Start wardend on a new, empty "+
			"data directory (or database), then move the vault data with an export from a client and an import",
			ErrForeignDatabase, what)
	}
	if clash == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s already holds tables named like wardend's (users, ciphers, ...) but no wardend "+
		"schema_migrations table, so another program created them. wardend has not changed it. "+
		"Point WARDEND_DATA_DIR (or WARDEND_DATABASE_URL) at a new, empty location", ErrForeignDatabase, what)
}

// checkSQLiteFile inspects an existing database file read-only.
func checkSQLiteFile(ctx context.Context, path string) error {
	st, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && st.Size() == 0) {
		return nil
	}
	if err != nil {
		return err
	}
	q := url.Values{}
	q.Set("mode", "ro")
	if _, err := os.Stat(path + "-wal"); errors.Is(err, os.ErrNotExist) {
		// No -wal file: no connection has the database open (in WAL mode
		// it exists while one does) and every commit is in the main file.
		// immutable reads that file without locking, so no -wal and -shm
		// files are created next to a database nobody uses any more. With
		// a -wal file present (a running server, or commits not yet
		// checkpointed) the normal read-only open reads them too.
		q.Set("immutable", "1")
	}
	q.Add("_pragma", "busy_timeout(10000)")
	d, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+"?"+q.Encode())
	if err != nil {
		return fmt.Errorf("open sqlite %s: %w", path, err)
	}
	defer d.Close()
	tables, err := listTables(ctx, d)
	if err != nil {
		return fmt.Errorf("%w: %s cannot be read as a SQLite database (%w); wardend has not changed it", ErrForeignDatabase, path, err)
	}
	return checkSchemaOwner(tables, path)
}

// ErrSchemaNewer means the database was migrated by a newer wardend than this
// one. Running anyway would use a schema this code was not written for.
var ErrSchemaNewer = errors.New("database schema is newer than this wardend")

// checkNotNewer refuses a database whose schema_migrations holds a version
// above every migration this binary embeds. Versions the binary does not
// know but that lie below its newest one are fine: modules number their
// migrations independently (see Migrate).
func checkNotNewer(applied map[int]bool, ms []Migration) error {
	known := 0
	for _, m := range ms {
		known = max(known, m.Version)
	}
	newest := 0
	for v := range applied {
		newest = max(newest, v)
	}
	if newest <= known {
		return nil
	}
	return fmt.Errorf("%w: schema_migrations holds version %04d, the newest this wardend knows is %04d. "+
		"An older wardend is running on a database a newer one has migrated; nothing has been changed. "+
		"Start the newer image again, or restore the backup made before the upgrade (database and data directory together)",
		ErrSchemaNewer, newest, known)
}

func apply(ctx context.Context, d *sql.DB, ms []Migration) error {
	if _, err := d.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER NOT NULL PRIMARY KEY,
		name       TEXT    NOT NULL,
		applied_at TEXT    NOT NULL
	)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	applied, err := appliedVersions(ctx, d)
	if err != nil {
		return err
	}
	if err := checkNotNewer(applied, ms); err != nil {
		return err
	}

	for _, m := range ms {
		if applied[m.Version] {
			continue
		}
		if err := applyOne(ctx, d, m); err != nil {
			return fmt.Errorf("migration %04d_%s: %w", m.Version, m.Name, err)
		}
	}
	return nil
}

func appliedVersions(ctx context.Context, d *sql.DB) (map[int]bool, error) {
	rows, err := d.QueryContext(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	defer rows.Close()
	applied := map[int]bool{}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		applied[v] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return applied, nil
}

// foreignKeyViolations reports whether PRAGMA foreign_key_check lists any row.
func foreignKeyViolations(ctx context.Context, tx *sql.Tx) (bool, error) {
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	bad := rows.Next()
	if err := rows.Err(); err != nil {
		return false, err
	}
	return bad, nil
}

func applyOne(ctx context.Context, d *sql.DB, m Migration) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after a successful Commit
	if DialectOf(d) == Postgres {
		// A migration may rewrite a large table; statement_timeout
		// (sessionDefaults) is for request work.
		if _, err := tx.ExecContext(ctx, "SET LOCAL statement_timeout = 0"); err != nil {
			return err
		}
	}
	// Another process may have applied it since appliedVersions (several
	// instances starting together); the transaction holds the write lock now.
	var done int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations WHERE version=?", m.Version).Scan(&done); err != nil {
		return err
	}
	if done > 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
		m.Version, m.Name, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	// Foreign keys cannot be checked per statement inside a migration that
	// rebuilds tables, so verify the whole database before committing.
	// PostgreSQL checks them in every statement, DDL included.
	if DialectOf(d) == Postgres {
		return tx.Commit()
	}
	bad, err := foreignKeyViolations(ctx, tx)
	if err != nil {
		return err
	}
	if bad {
		return errors.New("foreign key check failed after migration")
	}
	return tx.Commit()
}
