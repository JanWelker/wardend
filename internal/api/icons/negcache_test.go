package icons

import (
	"fmt"
	"testing"
	"time"
)

func TestNegCacheTTLBoundAndQuota(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newNegCache(time.Minute, 5, 3, func() time.Time { return now })

	c.Add("a.example.com")
	if !c.Has("a.example.com") {
		t.Fatal("entry missing")
	}
	now = now.Add(2 * time.Minute)
	if c.Has("a.example.com") {
		t.Fatal("entry did not expire")
	}

	for i := range 10 {
		c.Add(fmt.Sprintf("h%d.example.co.uk", i))
	}
	if !c.Full("zzz.example.co.uk") {
		t.Fatal("quota per registrable domain not applied (public suffix co.uk)")
	}
	if c.Full("other.example.org") {
		t.Fatal("unrelated domain counted")
	}
	if c.ll.Len() != 3 {
		t.Fatalf("len %d, want 3", c.ll.Len())
	}

	for i := range 20 {
		c.Add(fmt.Sprintf("x.d%d.org", i))
	}
	if c.ll.Len() > 5 {
		t.Fatalf("cache grew past its bound: %d", c.ll.Len())
	}
}

// The registrable domain itself and its www name are not refused when made-up
// sub-domains have used up the quota, and their own misses are still recorded.
func TestNegCacheQuotaSparesMainNames(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newNegCache(time.Hour, 100, 3, func() time.Time { return now })
	for i := range 5 {
		c.Add(fmt.Sprintf("n%d.bank.example.com", i))
	}
	if !c.Full("other.bank.example.com") {
		t.Fatal("quota not used up")
	}
	for _, d := range []string{"example.com", "www.example.com"} {
		if c.Full(d) {
			t.Fatalf("%s refused because of made-up sub-domains", d)
		}
		c.Add(d)
		if !c.Has(d) {
			t.Fatalf("miss for %s not recorded", d)
		}
	}
}
