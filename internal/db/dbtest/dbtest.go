// Package dbtest gives tests a database of the dialect under test: SQLite
// in a temp dir by default, PostgreSQL when WARDEND_TEST_DATABASE_URL is set
// (a postgres:// URL of a database the tests may create schemas in). Every
// test gets its own schema, dropped when the test ends, so tests and
// packages run in parallel against one server.
//
//	WARDEND_TEST_DATABASE_URL='postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable' go test ./...
package dbtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/JanWelker/wardend/internal/db"
)

// EnvURL names the variable that selects PostgreSQL for the tests.
const EnvURL = "WARDEND_TEST_DATABASE_URL"

// Postgres reports whether the tests run against PostgreSQL.
func Postgres() bool { return os.Getenv(EnvURL) != "" }

// Dialect is the dialect under test.
func Dialect() db.Dialect {
	if Postgres() {
		return db.Postgres
	}
	return db.SQLite
}

var (
	adminOnce sync.Once
	admin     *sql.DB
	adminErr  error
)

func adminDB() (*sql.DB, error) {
	adminOnce.Do(func() {
		var cfg *pgx.ConnConfig
		cfg, adminErr = pgx.ParseConfig(os.Getenv(EnvURL))
		if adminErr != nil {
			return
		}
		admin = stdlib.OpenDB(*cfg)
		admin.SetMaxOpenConns(4)
	})
	return admin, adminErr
}

// SchemaURL creates an empty schema and returns the test database URL with
// that schema as its search_path. Only for PostgreSQL. The schema is dropped
// when t ends (after every cleanup registered later, so a server that uses
// it is closed first).
func SchemaURL(t testing.TB) string {
	t.Helper()
	if !Postgres() {
		t.Fatal("dbtest.SchemaURL without " + EnvURL)
	}
	a, err := adminDB()
	if err != nil {
		t.Fatalf("%s: %v", EnvURL, err)
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	schema := "wt_" + hex.EncodeToString(b)
	ctx := context.Background()
	if _, err := a.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create test schema: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if _, err := a.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop test schema %s: %v", schema, err)
		}
	})
	u, err := url.Parse(os.Getenv(EnvURL))
	if err != nil {
		t.Fatalf("%s: not a URL", EnvURL)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

// Open returns a migrated database of the dialect under test, closed when
// the test ends.
func Open(t testing.TB) *sql.DB {
	t.Helper()
	ctx := context.Background()
	var (
		d   *sql.DB
		err error
	)
	if Postgres() {
		u := SchemaURL(t)
		d, err = db.OpenPostgres(ctx, u, db.PostgresOptions{MaxOpenConns: 8, MaxIdleConns: 2})
	} else {
		d, err = db.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	}
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}
