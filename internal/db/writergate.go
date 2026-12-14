package db

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

// WriterGate is the in-process queue in front of PostgreSQL's writer lock.
//
// database/sql hands a connection to a transaction before BEGIN runs, so a
// write that waits for the advisory lock (see BeginTx) holds a pool
// connection while it waits. With every connection held by a waiting writer,
// reads queue behind them although nothing blocks them in the database. The
// store therefore takes the gate first, before it asks the pool for a
// connection: of this process's writers only one at a time holds a
// connection for the lock, and the others wait without one. The advisory
// lock stays, for other instances on the same database and for anything
// that writes through the *sql.DB without the store (migrations, tests).
//
// A waiter gives up when its context ends or after the wait of
// lock_timeout, the same bound the advisory lock has, with ErrWriterBusy.
type WriterGate struct {
	slot chan struct{}
	wait time.Duration // 0: only the context bounds the wait
}

// ErrWriterBusy is returned when a write waited longer than lock_timeout for
// another write of this process to finish.
var ErrWriterBusy = errors.New("db: timed out waiting for the writer lock (lock_timeout)")

func newWriterGate(wait time.Duration) *WriterGate {
	return &WriterGate{slot: make(chan struct{}, 1), wait: wait}
}

// Acquire waits for the gate. Call release exactly once when the write is
// finished (after commit or rollback).
func (g *WriterGate) Acquire(ctx context.Context) (release func(), err error) {
	release = func() { <-g.slot }
	select {
	case g.slot <- struct{}{}:
		return release, nil
	default:
	}
	var timeout <-chan time.Time
	if g.wait > 0 {
		t := time.NewTimer(g.wait)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case g.slot <- struct{}{}:
		return release, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timeout:
		return nil, ErrWriterBusy
	}
}

// WriterGateOf returns the writer gate of a database opened by OpenPostgres,
// nil for SQLite (whose writers wait in SQLite's own lock).
func WriterGateOf(d *sql.DB) *WriterGate {
	if drv, ok := d.Driver().(pgDriver); ok {
		return drv.gate
	}
	return nil
}

// IsWrite reports whether a statement may change data and so takes the
// writer lock outside a transaction on PostgreSQL. It fails closed: only
// statements that start with SELECT, SHOW, VALUES or TABLE are reads.
func IsWrite(query string) bool { return isWrite(query) }

// defaultLockTimeout is the gate's wait when lock_timeout cannot be read.
const defaultLockTimeout = 10 * time.Second

// pgDuration reads a PostgreSQL time setting such as lock_timeout: a number
// of milliseconds, or a number with one of the units us, ms, s, min, h, d.
// ok is false for anything else.
func pgDuration(v string) (d time.Duration, ok bool) {
	v = strings.TrimSpace(v)
	i := 0
	for i < len(v) && (v[i] >= '0' && v[i] <= '9') {
		i++
	}
	if i == 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(v[:i], 10, 64)
	if err != nil || n > 1<<31 {
		return 0, false
	}
	units := map[string]time.Duration{"": time.Millisecond, "us": time.Microsecond, "ms": time.Millisecond,
		"s": time.Second, "min": time.Minute, "h": time.Hour, "d": 24 * time.Hour}
	u, known := units[strings.TrimSpace(v[i:])]
	if !known {
		return 0, false
	}
	return time.Duration(n) * u, true
}
