package admin

import (
	"fmt"
	"testing"
	"time"
)

func TestSessionRegistryBounded(t *testing.T) {
	var g sessionRegistry
	now := time.Unix(1000, 0)
	for i := 0; i < 200; i++ {
		g.add(fmt.Sprint("sid", i), now.Add(time.Duration(i+1)*time.Minute), now)
	}
	if n := len(g.live); n > maxSessions {
		t.Fatalf("registry holds %d sessions", n)
	}
	if !g.valid("sid199", now) || g.valid("sid0", now) {
		t.Fatal("newest must stay, oldest must go")
	}
	g.remove("sid199")
	if g.valid("sid199", now) {
		t.Fatal("removed session still valid")
	}
	if g.valid("sid150", now.Add(24*time.Hour)) {
		t.Fatal("expired session valid")
	}
}
