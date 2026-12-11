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
