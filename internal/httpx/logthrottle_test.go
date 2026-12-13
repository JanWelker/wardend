package httpx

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

func TestLogThrottle(t *testing.T) {
	var buf lockedBuf
	log := slog.New(slog.NewTextHandler(&buf, nil))
	now := time.Unix(1000, 0)
	th := NewLogThrottle(2, time.Minute)
	th.now = func() time.Time { return now }
	for range 5 {
		th.Log(context.Background(), log, slog.LevelInfo, "event")
	}
	if n := strings.Count(buf.String(), "msg=event"); n != 2 {
		t.Fatalf("%d lines in the first window, want 2:\n%s", n, buf.String())
	}
	now = now.Add(time.Minute)
	th.Log(context.Background(), log, slog.LevelInfo, "event")
	out := buf.String()
	if n := strings.Count(out, "msg=event"); n != 3 || !strings.Contains(out, "suppressed=3") {
		t.Fatalf("the next window must write a line saying 3 were left out:\n%s", out)
	}
	th.Log(context.Background(), nil, slog.LevelInfo, "event") // a nil logger is not an error
}

// A refusal by a rate limit is written at warn, once per event up to the
// burst, and the access line of the request names the account when a handler
// recorded it. Without a rate limit nothing extra is written.
func TestLoggingRateLimitRefusals(t *testing.T) {
	var buf lockedBuf
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	h := Logging(log)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		SetLogUser(r.Context(), "user-1")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	for range refusalLogBurst + 15 {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x", http.NoBody))
	}
	out := buf.String()
	if n := strings.Count(out, "rate limit refused a request"); n != refusalLogBurst {
		t.Fatalf("%d refusal lines, want %d", n, refusalLogBurst)
	}
	if !strings.Contains(out, "level=WARN msg=\"rate limit refused a request\"") || !strings.Contains(out, "user=user-1") {
		t.Fatalf("refusal line lacks level or user:\n%s", out)
	}

	buf = lockedBuf{}
	ok := Logging(log)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	ok.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x", http.NoBody))
	if strings.Contains(buf.String(), "rate limit") || strings.Contains(buf.String(), "user=") {
		t.Fatalf("unexpected output:\n%s", buf.String())
	}
}
