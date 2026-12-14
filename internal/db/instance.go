package db

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5"
)

// instanceLockSQL tries to take the instance lock of the current schema: a
// session-level advisory lock, held as long as the connection that took it
// lives. It is in a different class (first key) than the writer lock, so
// the two never wait for each other.
const instanceLockSQL = `SELECT pg_try_advisory_lock(2013265921, hashtext(current_schema()))`

// InstanceLock is a PostgreSQL connection of its own, outside the pool, that
// holds the instance lock of wardend's schema while this process runs. A
// second instance on the same database and schema cannot take it, which is
// how it learns that it is not alone. It is a detector, not a mutex: nothing
// waits for it.
type InstanceLock struct {
	cfg  *pgx.ConnConfig
	mu   sync.Mutex
	conn *pgx.Conn
	held bool
}

// NewInstanceLock prepares the instance lock for the database at rawURL; it
// connects on the first Check.
func NewInstanceLock(rawURL string) (*InstanceLock, error) {
	cfg, err := ParsePostgresURL(rawURL)
	if err != nil {
		return nil, fmt.Errorf("WARDEND_DATABASE_URL: %w", err)
	}
	return &InstanceLock{cfg: cfg}, nil
}

// Check reports whether this process holds the instance lock, taking it if
// it is free. A lost connection (database restart, network) is replaced
// and the lock taken again. An error means it could not tell.
func (l *InstanceLock) Check(ctx context.Context) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn != nil && l.conn.Ping(ctx) != nil {
		_ = l.conn.Close(ctx)
		l.conn, l.held = nil, false
	}
	if l.conn == nil {
		c, err := pgx.ConnectConfig(ctx, l.cfg)
		if err != nil {
			return false, fmt.Errorf("instance lock: connect: %w", err)
		}
		l.conn = c
	}
	if l.held {
		return true, nil
	}
	if err := l.conn.QueryRow(ctx, instanceLockSQL).Scan(&l.held); err != nil {
		return false, fmt.Errorf("instance lock: %w", err)
	}
	return l.held, nil
}

// Close ends the connection and with it the lock.
func (l *InstanceLock) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn == nil {
		return nil
	}
	err := l.conn.Close(context.Background())
	l.conn, l.held = nil, false
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
