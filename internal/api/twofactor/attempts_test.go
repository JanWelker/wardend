package twofactor_test

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/twofactor"
	"github.com/JanWelker/wardend/internal/testutil"
)

// A burst of parallel wrong codes gets at most threshold comparisons: every
// guess is paid for before it is compared, so requests that arrive after the
// budget is spent are refused without ever reaching the comparison.
//
// The comparison hook holds every request that gets to compare until all the
// refused ones have answered. With "check, then charge" nobody is refused
// while the compared ones are held (nothing was charged yet), so the test
// would time out instead of passing.
func TestParallelWrongCodesGetAtMostThresholdComparisons(t *testing.T) {
	const threshold = 5 // the default lockout threshold
	const n = 40
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	key := enableTOTP(t, srv, alice)
	srv.Mailer.Reset()

	var compared atomic.Int64
	release := make(chan struct{})
	restore := twofactor.SetCompareHook(func() {
		compared.Add(1)
		<-release
	})
	defer restore()

	type result struct {
		status int
		desc   any
	}
	results := make(chan result, n)
	var wg sync.WaitGroup
	for i := range n {
		// Distinct wrong codes (codes of far-away time steps).
		bad := totpCode(t, key, srv.Clock.Now().Add(time.Duration(i+10)*time.Hour))
		form := alice.LoginForm()
		for k, v := range twoFA(0, bad) {
			form[k] = v
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, out := alice.Token(form)
			results <- result{st, out["error_description"]}
		}()
	}

	// The n-threshold refused requests answer while the compared ones wait.
	refused := 0
	deadline := time.After(20 * time.Second)
	for refused < n-threshold {
		select {
		case r := <-results:
			if r.status != http.StatusTooManyRequests {
				close(release)
				t.Fatalf("a request answered while held: %d %v", r.status, r.desc)
			}
			refused++
		case <-deadline:
			got := compared.Load()
			close(release)
			t.Fatalf("only %d of %d surplus requests were refused; %d reached the comparison, want at most %d",
				refused, n-threshold, got, threshold)
		}
	}
	if got := compared.Load(); got != threshold {
		t.Errorf("%d codes compared, want exactly %d", got, threshold)
	}
	close(release)
	wg.Wait()
	close(results)
	for r := range results {
		if r.status != http.StatusBadRequest {
			t.Errorf("compared request answered %d, want 400", r.status)
		}
	}
	if _, ok := srv.Mailer.Last("TwoFactorLockout", alice.Email); !ok {
		t.Error("no lockout mail after the budget was spent")
	}
	srv.Clock.Advance(30 * time.Second)
	if st, _ := loginWith(alice, twoFA(0, totpCode(t, key, srv.Clock.Now()))); st != http.StatusTooManyRequests {
		t.Errorf("correct code during the lockout: %d", st)
	}
}

// A correct code gives its charge back and resets the count, so honest logins
// never run into the budget however often they happen.
func TestCorrectCodesDoNotSpendTheBudget(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	key := enableTOTP(t, srv, alice)
	for range 20 {
		srv.Clock.Advance(30 * time.Second)
		if st, out := loginWith(alice, twoFA(0, totpCode(t, key, srv.Clock.Now()))); st != http.StatusOK {
			t.Fatalf("login: %d %v", st, out["error_description"])
		}
		// One wrong code between the good ones does not add up either.
		bad := totpCode(t, key, srv.Clock.Now().Add(3*time.Hour))
		if st, _ := loginWith(alice, twoFA(0, bad)); st != http.StatusBadRequest {
			t.Fatalf("wrong code: %d", st)
		}
	}
}
