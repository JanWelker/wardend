package icons

import (
	"container/list"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// negCache remembers domains without an icon. It lives in memory only: the
// old on-disk ".miss" files let anyone fill the data volume with one empty
// file per made-up host name. Entries expire after ttl, the whole set is
// bounded, and each registrable domain (eTLD+1) may hold only perDomain live
// entries, so one attacker-controlled zone cannot flush the cache with
// endless sub-domains.
type negCache struct {
	mu        sync.Mutex
	ttl       time.Duration
	max       int
	perDomain int
	now       func() time.Time

	ll    *list.List // front = newest
	items map[string]*list.Element
	count map[string]int // live entries per registrable domain
}

type negEntry struct {
	domain, reg string
	at          time.Time
}

func newNegCache(ttl time.Duration, maxEntries, perDomain int, now func() time.Time) *negCache {
	return &negCache{ttl: ttl, max: maxEntries, perDomain: perDomain, now: now,
		ll: list.New(), items: map[string]*list.Element{}, count: map[string]int{}}
}

// registrable returns the eTLD+1 of domain, or domain itself when it has none.
func registrable(domain string) string {
	if r, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
		return r
	}
	return domain
}

func (c *negCache) removeLocked(el *list.Element) {
	e, _ := el.Value.(*negEntry)
	c.ll.Remove(el)
	delete(c.items, e.domain)
	c.count[e.reg]--
	if c.count[e.reg] <= 0 {
		delete(c.count, e.reg)
	}
}

// expireLocked drops entries older than ttl (the back of the list is oldest).
func (c *negCache) expireLocked() {
	now := c.now()
	for el := c.ll.Back(); el != nil; el = c.ll.Back() {
		if e, _ := el.Value.(*negEntry); now.Sub(e.at) < c.ttl {
			return
		}
		c.removeLocked(el)
	}
}

// Has reports whether domain has a live negative entry.
func (c *negCache) Has(domain string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked()
	_, ok := c.items[domain]
	return ok
}

// exempt reports whether domain is the registrable domain itself or its
// "www." name: the sites people actually keep in their vaults. The quota
// exists to stop endless made-up sub-domains, and names that anyone can
// invent below a zone must not be able to use it up for the zone's own main
// site. Fetches of these two names stay bounded by the per-client limiter and
// the global fetch cap.
func exempt(domain, reg string) bool { return domain == reg || domain == "www."+reg }

// Full reports whether domain's registrable domain has used up its quota, in
// which case the caller must answer "no icon" without fetching. The
// registrable domain itself and its "www." name are never refused.
func (c *negCache) Full(domain string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked()
	reg := registrable(domain)
	return !exempt(domain, reg) && c.count[reg] >= c.perDomain
}

// Add records a miss. Past the registrable-domain quota it is a no-op, except
// for the names Full never refuses (the whole set stays bounded by max).
func (c *negCache) Add(domain string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked()
	if _, ok := c.items[domain]; ok {
		return
	}
	reg := registrable(domain)
	if c.count[reg] >= c.perDomain && !exempt(domain, reg) {
		return
	}
	for c.ll.Len() >= c.max {
		c.removeLocked(c.ll.Back())
	}
	c.items[domain] = c.ll.PushFront(&negEntry{domain: domain, reg: reg, at: c.now()})
	c.count[reg]++
}
