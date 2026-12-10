package httpx

import (
	"container/list"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// Limiter is a set of token buckets keyed by string (an IP, an account, ...).
// Memory is bounded: at most maxKeys buckets are tracked and the least
// recently used one is evicted when a new key arrives. Eviction can only make
// the limiter more permissive for the evicted key, never deny someone else.
type Limiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	maxKeys int
	now     func() time.Time
	lru     *list.List // front = most recent
	buckets map[string]*list.Element
}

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
		if l.lru.Len() >= l.maxKeys {
			old := l.lru.Back()
			l.lru.Remove(old)
			delete(l.buckets, bucketOf(old).key)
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
	tokens := b.tokens
	if elapsed := l.now().Sub(b.last).Seconds(); elapsed > 0 {
		tokens = min(l.burst, tokens+elapsed*l.rate)
	}
	return tokens < 1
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
