package sends_test

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// A file send that announces a tiny size must not be able to store a large
// file and so slip past the per-user quota, even when repeated many times.
func TestUploadQuotaUsesRealSize(t *testing.T) {
	const quota = 1000
	f := newFixture(t, func(c *config.Config) { c.UserSendLimit = quota })
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	big := strings.Repeat("A", 1<<20)
	for i := 0; i < 5; i++ {
		resp := f.createFile(alice, k, 1, nil)
		id := resp["sendResponse"].(map[string]any)["id"].(string)
		if st, _ := f.upload(alice, "/api"+resp["url"].(string), big); st != 400 {
			t.Fatalf("upload of 1 MiB announced as 1 byte: %d", st)
		}
		if st := alice.GetJSON("/api/sends/"+id, nil); st != 404 {
			t.Fatalf("send survived the refused upload: %d", st)
		}
	}
	used, err := f.srv.Deps.Store.SendFileBytes(t.Context(), alice.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if used > quota {
		t.Fatalf("quota exceeded: %d bytes recorded with a %d byte quota", used, quota)
	}
	// An upload of exactly the announced size still works under a quota.
	resp := f.createFile(alice, k, 400, nil)
	if st, msg := f.upload(alice, "/api"+resp["url"].(string), strings.Repeat("x", 400)); st != 200 {
		t.Fatalf("exact upload: %d %s", st, msg)
	}
	// So does a slightly smaller one (the downward leeway stays).
	resp = f.createFile(alice, k, 400, nil)
	if st, msg := f.upload(alice, "/api"+resp["url"].(string), strings.Repeat("x", 300)); st != 200 {
		t.Fatalf("smaller upload: %d %s", st, msg)
	}
	if used, _ = f.srv.Deps.Store.SendFileBytes(t.Context(), alice.UserID); used != 700 {
		t.Fatalf("recorded usage %d, want 700", used)
	}
}

// parallelGuesses fires n requests at once and counts the ones that were
// evaluated (400) and the ones refused by the limiter (429).
func parallelGuesses(n int, do func(i int) int) (evaluated, limited int32) {
	var ev, lim atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			switch do(i) {
			case 400:
				ev.Add(1)
			case 429:
				lim.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	return ev.Load(), lim.Load()
}

// The per-send budget for wrong passwords must hold for parallel guesses
// too, not only for sequential ones.
func TestParallelPasswordGuessesLimited(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "x", map[string]any{"password": "right", "authType": 1})
	aid := s["accessId"].(string)
	evaluated, limited := parallelGuesses(50, func(i int) int {
		st, _ := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": fmt.Sprint("guess", i)}, nil)
		return st
	})
	if evaluated > 5 || evaluated+limited != 50 {
		t.Fatalf("50 parallel guesses: %d evaluated, %d limited (burst is 5)", evaluated, limited)
	}
}

func TestParallelOTPGuessesLimited(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com" })
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "for bob", map[string]any{"authType": 0, "emails": "bob@example.com"})
	aid := s["accessId"].(string)
	if st, _ := f.token(aid, url.Values{"email": {"bob@example.com"}}); st != 400 {
		t.Fatalf("request code: %d", st)
	}
	evaluated, limited := parallelGuesses(50, func(i int) int {
		st, _ := f.token(aid, url.Values{"email": {"bob@example.com"}, "otp": {fmt.Sprintf("x%05d", i)}})
		return st
	})
	if evaluated > 5 || evaluated+limited != 50 {
		t.Fatalf("50 parallel code guesses: %d evaluated, %d limited (burst is 5)", evaluated, limited)
	}
}

func TestSendAccessAttemptsConfigurable(t *testing.T) {
	f := newFixture(t, func(c *config.Config) {
		c.Lookup = config.MapLookup(map[string]string{"WARDEND_SEND_ACCESS_ATTEMPTS_BURST": "1"})
	})
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "x", map[string]any{"password": "right", "authType": 1})
	aid := s["accessId"].(string)
	for i, want := range []int{400, 429} {
		if st, _ := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": "wrong"}, nil); st != want {
			t.Fatalf("attempt %d: %d, want %d", i, st, want)
		}
	}
	// A send without protection never touches the limiter.
	open := f.createText(alice, k, "x", nil)
	for i := 0; i < 3; i++ {
		if st, _ := f.anon("POST", "/api/sends/access/"+open["accessId"].(string), nil, nil); st != 200 {
			t.Fatalf("unprotected access %d: %d", i, st)
		}
	}
}
