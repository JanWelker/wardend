package identity_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/server"
	"github.com/JanWelker/wardend/internal/testutil"
)

// throttleCfg: 3 failures open a window of 1m, doubling up to 3m.
func throttleCfg(c *config.Config) {
	c.Lookup = config.MapLookup(map[string]string{
		"WARDEND_LOGIN_LOCKOUT_THRESHOLD": "3",
		"WARDEND_LOGIN_LOCKOUT_BASE":      "1m",
		"WARDEND_LOGIN_LOCKOUT_MAX":       "3m",
	})
}

type answer struct {
	status     int
	retryAfter string
	body       string
}

// tokenRaw posts form to the token endpoint of srv and keeps status, body and
// the Retry-After header.
func tokenRaw(t *testing.T, srv *testutil.Server, form url.Values) answer {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/identity/connect/token",
		strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer{resp.StatusCode, resp.Header.Get("Retry-After"), string(b)}
}

func wrongForm(c *testutil.Client) url.Values {
	f := c.LoginForm()
	f.Set("password", "bm90LXRoZS1wYXNzd29yZA==")
	return f
}

func failN(t *testing.T, c *testutil.Client, n int) {
	t.Helper()
	for i := range n {
		if a := tokenRaw(t, c.Srv, wrongForm(c)); a.status != http.StatusBadRequest {
			t.Fatalf("wrong password %d: %d %s", i+1, a.status, a.body)
		}
	}
}

// correct logs in with the right password and returns the answer.
func correct(t *testing.T, c *testutil.Client) answer {
	t.Helper()
	return tokenRaw(t, c.Srv, c.LoginForm())
}

func requireWindow(t *testing.T, a answer, retryAfter string) {
	t.Helper()
	if a.status != http.StatusTooManyRequests || a.retryAfter != retryAfter {
		t.Fatalf("want 429 with Retry-After %s, got %d %q %s", retryAfter, a.status, a.retryAfter, a.body)
	}
}

// Windows open after the threshold, refuse the correct password too, double
// per further window up to the cap, and a correct password after a window
// resets everything.
func TestPasswordWindowsGrowAndCap(t *testing.T) {
	srv := testutil.NewServer(t, throttleCfg)
	alice := srv.NewUser("alice@example.com")
	srv.Mailer.Reset()

	failN(t, alice, 3)
	requireWindow(t, correct(t, alice), "60")
	if _, ok := srv.Mailer.Last("LoginLockout", alice.Email); !ok {
		t.Fatal("owner not told about the first window")
	}
	srv.Clock.Advance(59 * time.Second)
	requireWindow(t, correct(t, alice), "1")

	srv.Clock.Advance(time.Second)
	failN(t, alice, 3)
	requireWindow(t, correct(t, alice), "120") // doubled

	srv.Clock.Advance(2 * time.Minute)
	failN(t, alice, 3)
	requireWindow(t, correct(t, alice), "180") // 4m capped at 3m

	if n := countMails(srv, "LoginLockout"); n != 1 {
		t.Errorf("%d lockout mails, want one for the first window only", n)
	}

	srv.Clock.Advance(3 * time.Minute)
	if a := correct(t, alice); a.status != http.StatusOK {
		t.Fatalf("correct password after the window: %d %s", a.status, a.body)
	}
	// Reset: two failures leave the next attempt open, three open a base-length window.
	failN(t, alice, 2)
	if a := correct(t, alice); a.status != http.StatusOK {
		t.Fatalf("success did not reset the count: %d %s", a.status, a.body)
	}
	failN(t, alice, 3)
	requireWindow(t, correct(t, alice), "60")
}

// The count is in the database: a restarted server (fresh in-memory
// limiters) still refuses.
func TestPasswordWindowSurvivesRestart(t *testing.T) {
	srv := testutil.NewServer(t, throttleCfg)
	alice := srv.NewUser("alice@example.com")
	failN(t, alice, 2)

	cfg := *srv.Config
	s2, err := server.New(context.Background(), &cfg, server.Options{Clock: srv.Clock, Mailer: srv.Mailer, Notifier: srv.Notifier})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptestServer(t, s2)
	srv2 := &testutil.Server{Server: hs, T: t, Deps: s2.Deps, Config: &cfg, Mailer: srv.Mailer, Notifier: srv.Notifier,
		Clock: srv.Clock, App: s2}
	alice.Srv = srv2

	failN(t, alice, 1) // the third failure, counted on top of the two before the restart
	requireWindow(t, correct(t, alice), "60")
}

// An address without an account is counted, refused and answered exactly like
// one with an account: status, body and Retry-After of every step agree.
func TestPasswordThrottleSameForUnknownAddress(t *testing.T) {
	srv := testutil.NewServer(t, throttleCfg)
	owner := srv.NewUser("alice@example.com")
	alice := srv.NewClient(owner.Email)         // the right password, on a device the account does not know
	ghost := srv.NewClient("ghost@example.com") // never registered
	// Naming a device of another account changes nothing either.
	ghost2 := srv.NewClient("ghost2@example.com")
	ghost2.DeviceID = owner.DeviceID
	srv.Mailer.Reset()

	// w: wrong password, c: the client's own password, +: 30 seconds pass.
	for i, step := range "wwwc+c+wwwc+" {
		if step == '+' {
			srv.Clock.Advance(30 * time.Second)
			continue
		}
		send := func(c *testutil.Client) answer {
			if step == 'w' {
				return tokenRaw(t, srv, wrongForm(c))
			}
			return correct(t, c)
		}
		a, g, g2 := send(alice), send(ghost), send(ghost2)
		if step == 'c' && a.status != http.StatusTooManyRequests {
			t.Fatalf("step %d: the owner's password was not refused in a window: %d %s", i, a.status, a.body)
		}
		for _, o := range []answer{g, g2} {
			if a.status != o.status || a.body != o.body || a.retryAfter != o.retryAfter {
				t.Fatalf("step %d differs:\n  account:    %d %q %s\n  no account: %d %q %s", i, a.status, a.retryAfter, a.body,
					o.status, o.retryAfter, o.body)
			}
		}
	}
	for _, g := range []*testutil.Client{ghost, ghost2} {
		if _, ok := srv.Mailer.Last("LoginLockout", g.Email); ok {
			t.Error("mail to an address without an account")
		}
	}
	if _, ok := srv.Mailer.Last("LoginLockout", alice.Email); !ok {
		t.Error("no mail to the owner")
	}
}

// Parallel failures are all counted, and of a burst at most threshold get to
// compare: the count is a guarded UPDATE made before the comparison.
func TestPasswordThrottleCountsParallelFailures(t *testing.T) {
	srv := testutil.NewServer(t, throttleCfg)
	alice := srv.NewUser("alice@example.com")

	const n = 12
	var wg sync.WaitGroup
	statuses := make(chan int, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses <- tokenRaw(t, srv, wrongForm(alice)).status
		}()
	}
	wg.Wait()
	close(statuses)
	compared := 0
	for st := range statuses {
		switch st {
		case http.StatusBadRequest:
			compared++
		case http.StatusTooManyRequests:
		default:
			t.Errorf("status %d", st)
		}
	}
	if compared != 3 {
		t.Fatalf("%d of %d parallel guesses compared, want exactly the threshold 3", compared, n)
	}
	requireWindow(t, correct(t, alice), "60")
}

// Two parallel failures are both counted: with one lost, the third failure
// would not open a window.
func TestPasswordThrottleTwoParallelFailuresBothCount(t *testing.T) {
	srv := testutil.NewServer(t, throttleCfg)
	alice := srv.NewUser("alice@example.com")
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tokenRaw(t, srv, wrongForm(alice))
		}()
	}
	wg.Wait()
	failN(t, alice, 1)
	requireWindow(t, correct(t, alice), "60")
}

// Requests refused before the password is checked are not counted: a
// malformed one, and one the in-memory limiter refused.
func TestPasswordThrottleSkipsUncheckedRequests(t *testing.T) {
	srv := testutil.NewServer(t, throttleCfg, func(c *config.Config) {
		c.LoginRateLimit = config.RateLimit{PerMinute: 1, Burst: 2}
	})
	alice := srv.NewUser("alice@example.com")
	srv.Clock.Advance(time.Hour) // refill the IP bucket after the signup login

	malformed := wrongForm(alice)
	malformed.Del("deviceName")
	for range 5 {
		if a := tokenRaw(t, srv, malformed); a.status != http.StatusBadRequest || !strings.Contains(a.body, "invalid_request") {
			t.Fatalf("malformed: %d %s", a.status, a.body)
		}
	}
	failN(t, alice, 2)
	if a := tokenRaw(t, srv, wrongForm(alice)); a.status != http.StatusTooManyRequests || a.retryAfter != "" {
		t.Fatalf("in-memory limit: %d %q %s", a.status, a.retryAfter, a.body)
	}
	srv.Clock.Advance(time.Hour)
	if a := correct(t, alice); a.status != http.StatusOK {
		t.Fatalf("an unchecked request was counted: %d %s", a.status, a.body)
	}
}

// A window concerns the password step only: existing sessions refresh, and
// the second-factor lockout is not charged by password failures.
func TestPasswordWindowLeavesSessions(t *testing.T) {
	srv := testutil.NewServer(t, throttleCfg)
	alice := srv.NewUser("alice@example.com")
	failN(t, alice, 3)
	if st, out := alice.Refresh(); st != http.StatusOK {
		t.Fatalf("refresh during a window: %d %v", st, out)
	}
}

// The body of a window refusal is the token endpoint's usual 429.
func TestPasswordWindowBody(t *testing.T) {
	srv := testutil.NewServer(t, throttleCfg)
	alice := srv.NewUser("alice@example.com")
	failN(t, alice, 3)
	a := correct(t, alice)
	var m map[string]any
	if err := json.NewDecoder(bytes.NewReader([]byte(a.body))).Decode(&m); err != nil {
		t.Fatal(err)
	}
	if m["error"] != "invalid_request" || m["error_description"] != "Too many requests, try again later." {
		t.Fatalf("body %v", m)
	}
}

func countMails(srv *testutil.Server, kind string) int {
	n := 0
	for _, m := range srv.Mailer.Sent() {
		if m.Kind == kind {
			n++
		}
	}
	return n
}

func httptestServer(t *testing.T, s *server.Server) *httptest.Server {
	t.Helper()
	hs := httptest.NewServer(s.Handler)
	t.Cleanup(func() {
		hs.Close()
		s.Close()
	})
	return hs
}

// outsiderWindows drives the address of c into the capped window from a
// device the account does not know.
func outsiderWindows(t *testing.T, srv *testutil.Server, c *testutil.Client) *testutil.Client {
	t.Helper()
	outsider := srv.NewClient(c.Email)
	for _, wait := range []time.Duration{time.Minute, 2 * time.Minute, 0} {
		failN(t, outsider, 3)
		srv.Clock.Advance(wait)
	}
	requireWindow(t, correct(t, outsider), "180") // capped
	return outsider
}

// A window that an outsider keeps open on the address does not keep the
// owner's existing devices out; a new device waits, even with the right
// password.
func TestKnownDeviceIgnoresAddressWindow(t *testing.T) {
	srv := testutil.NewServer(t, throttleCfg)
	alice := srv.NewUser("alice@example.com")
	outsiderWindows(t, srv, alice)
	if a := correct(t, alice); a.status != http.StatusOK {
		t.Fatalf("owner on a known device: %d %s", a.status, a.body)
	}
	newDevice := srv.NewClient(alice.Email)
	requireWindow(t, correct(t, newDevice), "180")
}

// Wrong passwords from a known device open a window for that device only.
func TestKnownDeviceWindowIsItsOwn(t *testing.T) {
	srv := testutil.NewServer(t, throttleCfg)
	alice := srv.NewUser("alice@example.com")
	srv.Mailer.Reset()
	failN(t, alice, 3)
	requireWindow(t, correct(t, alice), "60")
	m, ok := srv.Mailer.Last("LoginLockout", alice.Email)
	if !ok || m.Args["deviceName"] != "test" {
		t.Fatalf("device window mail: %v %+v", ok, m)
	}
	if a := correct(t, srv.NewClient(alice.Email)); a.status != http.StatusOK {
		t.Fatalf("a known device's failures closed the address: %d %s", a.status, a.body)
	}
	srv.Clock.Advance(time.Minute)
	if a := correct(t, alice); a.status != http.StatusOK {
		t.Fatalf("after the device window: %d %s", a.status, a.body)
	}
}

// A removed device is a new device again: the address window applies.
func TestRemovedDeviceLosesExemption(t *testing.T) {
	srv := testutil.NewServer(t, throttleCfg)
	alice := srv.NewUser("alice@example.com")
	outsiderWindows(t, srv, alice)
	if st := alice.Delete("/api/devices/"+alice.DeviceID, nil); st != http.StatusOK {
		t.Fatalf("remove device: %d", st)
	}
	requireWindow(t, correct(t, alice), "180")
}

// The device row is in the database too.
func TestKnownDeviceWindowSurvivesRestart(t *testing.T) {
	srv := testutil.NewServer(t, throttleCfg)
	alice := srv.NewUser("alice@example.com")
	failN(t, alice, 2)
	cfg := *srv.Config
	s2, err := server.New(context.Background(), &cfg, server.Options{Clock: srv.Clock, Mailer: srv.Mailer, Notifier: srv.Notifier})
	if err != nil {
		t.Fatal(err)
	}
	alice.Srv = &testutil.Server{Server: httptestServer(t, s2), T: t, Deps: s2.Deps, Config: &cfg, Mailer: srv.Mailer,
		Notifier: srv.Notifier, Clock: srv.Clock, App: s2}
	failN(t, alice, 1)
	requireWindow(t, correct(t, alice), "60")
}
