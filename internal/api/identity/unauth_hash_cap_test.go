package identity_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// Password hashing for requests without an access token has a server-wide
// cap: when every slot stays taken, the password grant and the two-factor
// recovery answer 503 with Retry-After instead of queueing without bound.
// Logged-in users confirming their password use a separate pool and are
// not held up by it.
func TestUnauthHashingIsCappedServerWide(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.UnauthHashConcurrency = 1 })
	alice := srv.NewUser("alice@example.com")
	release, err := srv.Deps.Limits.UnauthHashSlot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	post := func(path, ct, body string) (int, string) {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		req.Header.Set("Content-Type", ct)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Retry-After")
	}
	var wg sync.WaitGroup
	for _, rq := range []struct{ path, ct, body string }{
		{"/identity/connect/token", "application/x-www-form-urlencoded", alice.LoginForm().Encode()},
		{"/api/two-factor/recover", "application/json", `{"email":"alice@example.com","masterPasswordHash":"x","recoveryCode":"y"}`},
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, retry := post(rq.path, rq.ct, rq.body)
			if st != http.StatusServiceUnavailable || retry == "" {
				t.Errorf("%s with the hashing slots taken: %d, Retry-After %q", rq.path, st, retry)
			}
		}()
	}
	if st := alice.PostJSON("/api/accounts/verify-password", map[string]any{"masterPasswordHash": alice.PasswordHash()}, nil); st != http.StatusOK {
		t.Errorf("authenticated password check while unauthenticated hashing is full: %d", st)
	}
	wg.Wait()
	release()
	if st, _ := alice.Login(); st != http.StatusOK {
		t.Fatalf("login once a slot is free: %d", st)
	}
}
