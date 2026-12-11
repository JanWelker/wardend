package httpx

import (
	"container/list"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// Limiter is a set of token buckets keyed by string (an IP, an account, ...).
// Memory is bounded: at most maxKeys buckets are tracked.
//
// When the table is full a new key evicts the least recently used bucket that
// still holds a token, never a blocked one: dropping a blocked bucket would
// hand its key a fresh budget, so anyone able to create many keys could
// otherwise reset a block. If no such bucket is found the new key is refused
// (Allow returns false), which is the trade-off: while an attacker keeps
// maxKeys buckets blocked at once, unknown keys are rate-limited too. That
// costs the attacker a full budget per key and is preferred to weakening a
// block. To stay cheap under the lock, at most evictScan buckets are examined
// from the LRU end; finding only blocked ones there counts as "all blocked".
type Limiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	maxKeys int
	now     func() time.Time
	lru     *list.List // front = most recent
	buckets map[string]*list.Element
}

// evictScan bounds the work of one eviction, keeping Allow amortised O(1).
const evictScan = 64

type bucket struct {
	key    string
	tokens float64
	last   time.Time
}

// NewLimiter returns a limiter refilling perMinute tokens per minute up to burst.
func NewLimiter(perMinute float64, burst, maxKeys int, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	if maxKeys <= 0 {
		maxKeys = 100_000
	}
	return &Limiter{rate: perMinute / 60, burst: float64(burst), maxKeys: maxKeys, now: now,
		lru: list.New(), buckets: map[string]*list.Element{}}
}

// Allow takes one token from key's bucket and reports whether one was available.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	el, ok := l.buckets[key]
	if !ok {
		if l.lru.Len() >= l.maxKeys && !l.evict(now) {
			return false
		}
		el = l.lru.PushFront(&bucket{key: key, tokens: l.burst, last: now})
		l.buckets[key] = el
	} else {
		l.lru.MoveToFront(el)
	}
	b := bucketOf(el)
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(l.burst, b.tokens+elapsed*l.rate)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Blocked reports whether key's bucket is currently empty, without taking a
// token or creating a bucket. Use it with Allow to charge only failures:
// check Blocked before the attempt, call Allow when the attempt fails.
func (l *Limiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	el, ok := l.buckets[key]
	if !ok {
		return false
	}
	b := bucketOf(el)
	return l.tokensAt(b, l.now()) < 1
}

// evict removes the least recently used bucket that holds a token (after
// refill) and reports whether it made room. Callers hold l.mu.
func (l *Limiter) evict(now time.Time) bool {
	el := l.lru.Back()
	for i := 0; el != nil && i < evictScan; i++ {
		if b := bucketOf(el); l.tokensAt(b, now) >= 1 {
			l.lru.Remove(el)
			delete(l.buckets, b.key)
			return true
		}
		el = el.Prev()
	}
	return false
}

// tokensAt is b's token count at now, including refill since it was last touched.
func (l *Limiter) tokensAt(b *bucket, now time.Time) float64 {
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		return min(l.burst, b.tokens+elapsed*l.rate)
	}
	return b.tokens
}

// Refund gives back one token taken by Allow, for attempts that turned out
// to be legitimate (the secret was correct). Use it only after a successful
// check: charging before the check is what stops parallel guesses, refunding
// afterwards keeps honest users from spending budget. It never creates a
// bucket and never raises one above burst.
func (l *Limiter) Refund(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	el, ok := l.buckets[key]
	if !ok {
		return
	}
	b := bucketOf(el)
	now := l.now()
	b.tokens = min(l.burst, l.tokensAt(b, now)+1)
	if now.After(b.last) {
		b.last = now
	}
}

// Len returns the number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lru.Len()
}

// IPKey returns the rate-limit key for an IP. IPv6 addresses are grouped by
// /64, since one host usually controls a whole /64 and could otherwise get a
// fresh bucket per address.
func IPKey(a netip.Addr) string {
	if !a.IsValid() {
		return "ip:unknown"
	}
	if a.Is4() {
		return "ip:" + a.String()
	}
	p, _ := a.Prefix(64)
	return "ip6:" + p.String()
}

// AllowIP is Allow keyed by the request's client IP.
func (l *Limiter) AllowIP(r *http.Request) bool {
	ip, _ := ClientIP(r.Context())
	return l.Allow(IPKey(ip))
}

// RateLimitIP is middleware that rejects requests with 429 when the client
// IP's bucket is empty.
func RateLimitIP(l *Limiter) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !l.AllowIP(r) {
				WriteError(w, r, nil, TooManyRequests())
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// bucketOf returns the bucket stored in an LRU element; elements are only
// ever created by this file with a *bucket value.
func bucketOf(el *list.Element) *bucket {
	b, _ := el.Value.(*bucket)
	return b
}
