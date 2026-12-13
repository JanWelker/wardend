package admin_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/admin"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/testutil"
)

// Rotating WARDEND_ADMIN_TOKEN must end sessions issued for the old token.
func TestSessionBoundToAdminToken(t *testing.T) {
	srv := newSrv(t)
	b := newBrowser(t, srv)
	b.mustLogin()
	if resp, _ := b.do(http.MethodGet, "/admin/users/overview", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("session before rotation: %d", resp.StatusCode)
	}
	srv.Config.AdminToken = crypto.HashArgon2idPHCWith("another-token-456", 19*1024, 1, 1)
	if resp, _ := b.do(http.MethodGet, "/admin/users/overview", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("session after rotation: %d, want redirect to login", resp.StatusCode)
	}
}

func postLogin(h http.Handler, i int, token string) *httptest.ResponseRecorder {
	form := url.Values{"csrf": {"x"}, "token": {token}}
	r := httptest.NewRequest(http.MethodPost, "/admin", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "wardend_admin_login", Value: "x"}) // attacker picks both halves of the double-submit
	r.RemoteAddr = fmt.Sprintf("[2001:db8:%x::1]:1234", i)             // one /64 per request
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// Regression for the Argon2id memory DoS: parallel logins from distinct /64s
// must never run more verifications at once than the semaphore allows.
func TestLoginBoundsConcurrentVerifications(t *testing.T) {
	var cur, peak atomic.Int32
	release := make(chan struct{})
	restore := admin.SetVerifyForTest(func(string, string) (bool, error) {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-release
		cur.Add(-1)
		return false, nil
	})
	defer restore()
	srv := newSrv(t)
	h := srv.App.Handler

	const n = 8 // below the global burst, so only the semaphore rejects
	codes := make([]int, n)
	var wg sync.WaitGroup
	var answered atomic.Int32
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = postLogin(h, i, "guess").Code
			answered.Add(1)
		}()
	}
	// The verifications stay blocked until release, so the only requests that
	// can answer now are the ones the semaphore refused: wait for all n-2 of
	// them instead of sleeping and hoping they got there.
	testutil.Eventually(t, 10*time.Second, "the surplus logins to be refused", func() bool { return answered.Load() >= n-2 })
	close(release)
	wg.Wait()

	if peak.Load() < 1 || peak.Load() > 2 {
		t.Fatalf("peak concurrent verifications = %d, want 1..2", peak.Load())
	}
	limited := 0
	for _, c := range codes {
		if c == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited < n-2 {
		t.Fatalf("only %d of %d got 429 (codes %v)", limited, n, codes)
	}
}

func TestLoginGlobalLimit(t *testing.T) {
	restore := admin.SetVerifyForTest(func(string, string) (bool, error) { return false, nil })
	defer restore()
	srv := newSrv(t, func(c *config.Config) { c.AdminRateLimit = config.RateLimit{PerMinute: 3, Burst: 3} })
	got429 := false
	for i := range 40 {
		if postLogin(srv.App.Handler, i, "guess").Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("distinct /64s were never limited globally")
	}
}

func TestLoginRejectsImplausibleTokensBeforeHashing(t *testing.T) {
	var calls atomic.Int32
	restore := admin.SetVerifyForTest(func(string, string) (bool, error) { calls.Add(1); return false, nil })
	defer restore()
	srv := newSrv(t)
	for i, tok := range []string{"", strings.Repeat("a", 1025)} {
		if c := postLogin(srv.App.Handler, i, tok).Code; c != http.StatusUnauthorized {
			t.Errorf("token len %d: status %d", len(tok), c)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("verifier ran %d times for implausible tokens", calls.Load())
	}
}

// Failed logins from a handful of addresses use up only the budget of
// failing addresses: the operator, whose address has not failed, still logs
// in while they keep trying.
func TestLoginFailuresFromFewAddressesDoNotLockOutTheOperator(t *testing.T) {
	restore := admin.SetVerifyForTest(func(_, tok string) (bool, error) { return tok == "the-right-token", nil })
	defer restore()
	srv := newSrv(t, func(c *config.Config) { c.AdminRateLimit = config.RateLimit{PerMinute: 3, Burst: 3} })
	limited := 0
	for round := range 3 {
		for i := range 20 {
			if c := postLogin(srv.App.Handler, i, fmt.Sprintf("guess-%d", round)).Code; c == http.StatusTooManyRequests {
				limited++
			}
		}
	}
	if limited == 0 {
		t.Fatal("the failing addresses were never limited")
	}
	if c := postLogin(srv.App.Handler, 999, "the-right-token").Code; c != http.StatusSeeOther {
		t.Fatalf("operator login during the failures: %d, want 303", c)
	}
}
