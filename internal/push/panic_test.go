package push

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

// A panic while delivering one job is logged and the worker goes on with
// the queue; before, it ended the process.
func TestWorkerSurvivesPanic(t *testing.T) {
	var buf lockedBuf
	p := newPusher(nil, slog.New(slog.NewTextHandler(&buf, nil)), nil, nil, Settings{Workers: 1, QueueSize: 4})
	p.cl = nil // every delivery dereferences it: a panic in the worker goroutine
	p.enqueue("/push/a", map[string]any{})
	p.enqueue("/push/b", map[string]any{})
	if err := p.Close(context.Background()); err != nil {
		t.Fatalf("queue not drained after a panic: %v", err)
	}
	if out := buf.String(); strings.Count(out, "in=\"push delivery\"") != 2 || !strings.Contains(out, "stack=") {
		t.Fatalf("both panics should be logged with a stack:\n%s", out)
	}
}
