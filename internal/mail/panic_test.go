package mail

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// A panic in a delivery is logged with its stack (not only "panicked"),
// never with the recipient, and the worker keeps draining the queue.
func TestDeliveryPanicLoggedWithStack(t *testing.T) {
	f := newFake(t, nil, false, false)
	var buf lockedBuf
	m, err := New(baseSettings(f, "off"), slog.New(slog.NewTextHandler(&buf, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	m.snd = nil // set before the first enqueue, which orders it before the worker reads it
	for range 2 {
		if err := m.SendWelcome(context.Background(), "alice@example.com"); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Close(context.Background()); err != nil {
		t.Fatalf("queue not drained after a panic: %v", err)
	}
	out := buf.String()
	if strings.Count(out, "mail delivery Welcome") != 2 || !strings.Contains(out, "stack=") {
		t.Fatalf("panics not logged with a stack:\n%s", out)
	}
	if strings.Contains(out, "alice@example.com") {
		t.Fatalf("recipient logged:\n%s", out)
	}
}
