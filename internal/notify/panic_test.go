package notify

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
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

// The writer of a connection runs in its own goroutine, outside
// httpx.Recover: a panic there must end that connection only, not the
// process.
func TestWriterPanicEndsConnectionOnly(t *testing.T) {
	var buf lockedBuf
	opt := DefaultHubOptions()
	opt.Revalidate = time.Millisecond // the first re-check panics
	h := NewHub(slog.New(slog.NewTextHandler(&buf, nil)), opt, nil, nil)
	defer h.Close()
	served := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(served)
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		c := newConn(h.ctx, ws, 4, time.Now())                                   //nolint:contextcheck // connections live on the hub's context, as in serveHub
		h.run(c, func(context.Context) sessionCheck { panic("revalidate bug") }) //nolint:contextcheck // same

	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http"), nil)
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	if err := ws.Write(ctx, websocket.MessageText, []byte(`{"protocol":"messagepack","version":1}`+"\x1e")); err != nil {
		t.Fatal(err)
	}
	for {
		if _, _, err := ws.Read(ctx); err != nil {
			break // the connection ends
		}
	}
	<-served
	if out := buf.String(); !strings.Contains(out, `in="websocket writer"`) || !strings.Contains(out, "stack=") {
		t.Fatalf("writer panic not logged:\n%s", out)
	}
}
