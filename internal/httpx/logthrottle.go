package httpx

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// LogThrottle lets a recurring security event (a failed token check, a
// rate-limit refusal) reach the log without letting a flood fill it: at most
// max lines per window pass, the rest are counted, and the first line of the
// next window says how many were left out ("suppressed"). It is per event
// kind, not per client: the point is the size of the log, and a flood from
// many addresses is as large as one from a single address.
type LogThrottle struct {
	max    int
	window time.Duration
	now    func() time.Time

	mu      sync.Mutex
	start   time.Time
	n       int
	dropped int
}

// NewLogThrottle returns a throttle passing burst lines per window.
func NewLogThrottle(burst int, window time.Duration) *LogThrottle {
	return &LogThrottle{max: burst, window: window, now: time.Now}
}

// allow reports whether a line may be written now and how many lines the
// throttle suppressed since the last one it let through.
func (t *LogThrottle) allow() (ok bool, suppressed int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now := t.now(); t.start.IsZero() || now.Sub(t.start) >= t.window {
		t.start, t.n = now, 0
	}
	if t.n >= t.max {
		t.dropped++
		return false, 0
	}
	t.n++
	suppressed, t.dropped = t.dropped, 0
	return true, suppressed
}

// Log writes the line at lvl unless the throttle suppresses it.
func (t *LogThrottle) Log(ctx context.Context, log *slog.Logger, lvl slog.Level, msg string, attrs ...any) {
	if log == nil {
		return
	}
	ok, suppressed := t.allow()
	if !ok {
		return
	}
	if suppressed > 0 {
		attrs = append(attrs, "suppressed", suppressed)
	}
	log.Log(ctx, lvl, msg, attrs...)
}
