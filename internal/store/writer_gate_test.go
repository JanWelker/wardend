package store_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/db"
	"github.com/JanWelker/wardend/internal/db/dbtest"
	"github.com/JanWelker/wardend/internal/store"
)

// On PostgreSQL, writers of one process queue for the writer lock without
// holding a pool connection: with a pool of two and many writers waiting
// behind a long transaction, reads still get a connection, and every writer
// completes once the transaction ends.
func TestWaitingWritersLeaveConnectionsForReads(t *testing.T) {
	if !dbtest.Postgres() {
		t.Skip("the writer gate exists on PostgreSQL only; SQLite writers wait in SQLite's lock")
	}
	ctx := context.Background()
	d, err := db.OpenPostgres(ctx, dbtest.SchemaURL(t), db.PostgresOptions{MaxOpenConns: 2, MaxIdleConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	s := store.New(d)
	if _, err := d.Exec(`CREATE TABLE gate_probe (id INTEGER NOT NULL PRIMARY KEY, x INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO gate_probe (id, x) VALUES (1, 0)`); err != nil {
		t.Fatal(err)
	}

	holding, finish := make(chan struct{}), make(chan struct{})
	holderDone := make(chan error, 1)
	go func() {
		holderDone <- s.Tx(ctx, func(*store.Store) error {
			close(holding)
			<-finish
			return nil
		})
	}()
	<-holding

	const writers = 20
	var wg sync.WaitGroup
	var done atomic.Int32
	errs := make(chan error, writers)
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			if i%2 == 0 {
				err = s.Tx(ctx, func(tx *store.Store) error {
					return tx.ExecForTest(ctx, `UPDATE gate_probe SET x=x+1 WHERE id=1`)
				})
			} else {
				err = s.ExecForTest(ctx, `UPDATE gate_probe SET x=x+1 WHERE id=1`)
			}
			if err != nil {
				errs <- err
				return
			}
			done.Add(1)
		}()
	}
	time.Sleep(200 * time.Millisecond) // let the writers queue up

	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	var x int
	err = s.QueryIntForTest(rctx, `SELECT x FROM gate_probe WHERE id=1`, &x)
	cancel()
	if err != nil {
		t.Fatalf("read while writers wait: %v (the pool is held by waiting writers)", err)
	}
	if n := done.Load(); n != 0 {
		t.Fatalf("%d writers ran while the transaction held the lock", n)
	}

	close(finish)
	if err := <-holderDone; err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("writer: %v", err)
	}
	if err := s.QueryIntForTest(ctx, `SELECT x FROM gate_probe WHERE id=1`, &x); err != nil || x != writers {
		t.Fatalf("x = %d, %v; want %d", x, err, writers)
	}
}

// A writer waiting in the gate gives up when its context ends.
func TestWaitingWriterHonoursContext(t *testing.T) {
	if !dbtest.Postgres() {
		t.Skip("the writer gate exists on PostgreSQL only")
	}
	ctx := context.Background()
	d, err := db.OpenPostgres(ctx, dbtest.SchemaURL(t), db.PostgresOptions{MaxOpenConns: 2, MaxIdleConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	s := store.New(d)
	holding, finish := make(chan struct{}), make(chan struct{})
	holderDone := make(chan error, 1)
	go func() {
		holderDone <- s.Tx(ctx, func(*store.Store) error {
			close(holding)
			<-finish
			return nil
		})
	}()
	<-holding
	wctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = s.Tx(wctx, func(*store.Store) error { return nil })
	if err == nil || wctx.Err() == nil {
		t.Fatalf("waiting writer: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("waiting writer did not give up with its context")
	}
	close(finish)
	if err := <-holderDone; err != nil {
		t.Fatal(err)
	}
}
