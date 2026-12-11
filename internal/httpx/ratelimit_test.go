package httpx

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestLimiterBurstThenDeny(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(60, 3, 100, clk.Now)
	for i := 0; i < 3; i++ {
		if !l.Allow("k") {
			t.Fatalf("request %d denied within burst", i)
		}
	}
	if l.Allow("k") {
		t.Error("request beyond burst allowed")
	}
}

func TestLimiterRefill(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(60, 2, 100, clk.Now) // 1 token per second
	l.Allow("k")
	l.Allow("k")
	if l.Allow("k") {
		t.Fatal("should be empty")
	}
	clk.Advance(500 * time.Millisecond)
	if l.Allow("k") {
		t.Error("half a token must not allow")
	}
	clk.Advance(500 * time.Millisecond)
	if !l.Allow("k") {
		t.Error("one token should have refilled")
	}
	if l.Allow("k") {
		t.Error("only one token refilled")
	}
	// Refill is capped at burst.
	clk.Advance(time.Hour)
	n := 0
	for l.Allow("k") {
		n++
		if n > 10 {
			break
		}
	}
	if n != 2 {
		t.Errorf("after long idle allowed %d, want burst 2", n)
	}
}

func TestLimiterClockGoingBackwards(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(60, 1, 100, clk.Now)
	l.Allow("k")
	clk.Advance(-time.Hour)
	if l.Allow("k") {
		t.Error("backwards clock must not grant tokens")
	}
}

func TestLimiterKeysIndependent(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(1, 1, 100, clk.Now)
	if !l.Allow("a") || l.Allow("a") {
		t.Fatal("a: want allow then deny")
	}
	if !l.Allow("b") {
		t.Error("b must have its own bucket")
	}
}

func TestLimiterMaxKeysEvictsLRU(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(1, 2, 3, clk.Now) // burst 2: one Allow leaves a token
	l.Allow("a")
	l.Allow("b")
	l.Allow("c")
	l.Allow("a")       // touch a (now blocked): b is the oldest with a token
	if !l.Allow("d") { // evicts b
		t.Fatal("d refused although b could be evicted")
	}
	if l.Len() != 3 {
		t.Fatalf("len = %d", l.Len())
	}
	if l.Allow("a") {
		t.Error("a should still be tracked and empty")
	}
	if _, ok := l.buckets["b"]; ok {
		t.Error("b should have been evicted")
	}
	for i := 0; i < 1000; i++ {
		l.Allow(fmt.Sprintf("key-%d", i))
		if l.Len() > 3 {
			t.Fatalf("len %d exceeds max", l.Len())
		}
	}
}

func blockKey(l *Limiter, k string) {
	for range 100 {
		if !l.Allow(k) {
			return
		}
	}
}

func TestLimiterFloodCannotResetBlockedBucket(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(1, 2, 10, clk.Now)
	blockKey(l, "victim")
	for i := 0; i < 5000; i++ {
		l.Allow(fmt.Sprintf("attacker-%d", i))
		if !l.Blocked("victim") {
			t.Fatalf("victim bucket reset after %d flood keys", i)
		}
		if l.Len() > 10 {
			t.Fatalf("len %d", l.Len())
		}
	}
}

func TestLimiterAllBlockedRefusesNewKey(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(1, 1, 3, clk.Now)
	for _, k := range []string{"a", "b", "c"} {
		blockKey(l, k)
	}
	if l.Allow("new") {
		t.Error("new key admitted although every bucket is blocked")
	}
	if l.Len() != 3 || !l.Blocked("a") || !l.Blocked("b") || !l.Blocked("c") {
		t.Error("table changed by refused key")
	}
	clk.Advance(2 * time.Minute) // buckets refill, so they are evictable again
	if !l.Allow("new") {
		t.Error("new key refused after buckets refilled")
	}
}

func TestLimiterRefund(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(1, 2, 10, clk.Now)
	l.Refund("none") // unknown key: no bucket created
	if l.Len() != 0 {
		t.Fatal("Refund created a bucket")
	}
	l.Allow("k")
	l.Allow("k")
	if !l.Blocked("k") {
		t.Fatal("want blocked")
	}
	l.Refund("k")
	if l.Blocked("k") || !l.Allow("k") || l.Allow("k") {
		t.Error("refund should restore exactly one token")
	}
	l.Refund("k")
	l.Refund("k")
	l.Refund("k")
	n := 0
	for l.Allow("k") && n < 10 {
		n++
	}
	if n != 2 {
		t.Errorf("refund exceeded burst: %d tokens", n)
	}
}

// FuzzLimiterEvictionInvariant: whatever the key sequence, the table stays
// bounded and a blocked bucket is never dropped by new keys (the clock is
// frozen, so blocked buckets stay blocked).
func FuzzLimiterEvictionInvariant(f *testing.F) {
	f.Add([]byte("abcabcxyzzy"))
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	f.Fuzz(func(t *testing.T, keys []byte) {
		clk := newFakeClock()
		l := NewLimiter(1, 2, 4, clk.Now)
		blocked := map[string]bool{}
		for _, k := range keys {
			key := string(rune('a' + k%16))
			l.Allow(key)
			if l.Len() > 4 {
				t.Fatalf("len %d", l.Len())
			}
			if l.Blocked(key) {
				blocked[key] = true
			}
			for b := range blocked {
				if !l.Blocked(b) {
					t.Fatalf("blocked key %q lost its block", b)
				}
			}
		}
	})
}

func TestLimiterDefaultMaxKeys(t *testing.T) {
	l := NewLimiter(1, 1, 0, nil)
	if l.maxKeys != 100_000 {
		t.Errorf("maxKeys = %d", l.maxKeys)
	}
	if !l.Allow("x") {
		t.Error("nil clock should use time.Now")
	}
}

func TestLimiterConcurrent(t *testing.T) {
	l := NewLimiter(1, 5, 50, nil)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				l.Allow(fmt.Sprintf("k%d", (g*7+i)%100))
			}
		}(g)
	}
	wg.Wait()
	if l.Len() > 50 {
		t.Errorf("len %d", l.Len())
	}
}

func TestIPKey(t *testing.T) {
	tests := []struct {
		name string
		addr netip.Addr
		want string
	}{
		{"ipv4", netip.MustParseAddr("192.0.2.1"), "ip:192.0.2.1"},
		{"ipv4 neighbour distinct", netip.MustParseAddr("192.0.2.2"), "ip:192.0.2.2"},
		{"ipv6", netip.MustParseAddr("2001:db8:1:2:3:4:5:6"), "ip6:2001:db8:1:2::/64"},
		{"ipv6 same /64", netip.MustParseAddr("2001:db8:1:2:ffff::1"), "ip6:2001:db8:1:2::/64"},
		{"ipv6 other /64", netip.MustParseAddr("2001:db8:1:3::1"), "ip6:2001:db8:1:3::/64"},
		{"invalid", netip.Addr{}, "ip:unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IPKey(tt.addr); got != tt.want {
				t.Errorf("got %q want %q", got, tt.want)
			}
		})
	}
}

func TestRateLimitIPMiddleware(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(60, 2, 100, clk.Now)
	h := RateLimitIP(l)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	do := func(ip string) int {
		r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		if ip != "" {
			r = r.WithContext(WithClientIP(r.Context(), netip.MustParseAddr(ip)))
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i, want := range []int{204, 204, 429} {
		if got := do("192.0.2.1"); got != want {
			t.Errorf("req %d: %d want %d", i, got, want)
		}
	}
	if do("192.0.2.2") != 204 {
		t.Error("other IP should be allowed")
	}
	// Missing client IP shares the "unknown" bucket.
	do("")
	do("")
	if do("") != 429 {
		t.Error("unknown IP bucket should be limited")
	}
}
