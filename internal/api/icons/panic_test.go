package icons

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/app"
)

// A panic in the detached fetch (it parses untrusted remote data) must not
// end the process, and must release the flight, the per-IP count and the
// global slot so the next request for the domain can fetch again.
func TestFetchPanicReleasesFlight(t *testing.T) {
	h := &handler{
		d:       &app.Deps{Log: slog.New(slog.DiscardHandler)},
		s:       settings{fetchTimeout: time.Minute, maxPerIP: 1},
		f:       &fetcher{}, // nil client: download panics in the fetch goroutine
		sem:     make(chan struct{}, 1),
		flights: map[string]*flight{},
		perIP:   map[string]int{},
	}
	for i := range 2 {
		ok, limited := h.fetchOnce(context.Background(), "ip", "example.com", "example.com"+cacheSuffix)
		if !ok || limited {
			t.Fatalf("fetch %d: ok=%v limited=%v (slot or flight not released)", i, ok, limited)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.flights) != 0 || len(h.perIP) != 0 || len(h.sem) != 0 {
		t.Fatalf("state leaked: flights=%d perIP=%d sem=%d", len(h.flights), len(h.perIP), len(h.sem))
	}
}
