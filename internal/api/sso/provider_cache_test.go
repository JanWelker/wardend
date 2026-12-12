package sso_test

import (
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/testutil"
)

// waitFor polls cond for up to 5 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 500 {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// releaser closes a stall channel once, also at cleanup (before the fake
// provider's server, which waits for its stalled requests, is closed).
func releaser(t *testing.T) (ch chan struct{}, release func()) {
	t.Helper()
	ch = make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(ch) }) }
	t.Cleanup(release)
	return ch, release
}

// While one request refreshes the discovery document from a slow provider,
// the others are served the cached document instead of queueing behind it.
func TestSlowDiscoveryDoesNotQueueOtherLogins(t *testing.T) {
	s := newSSO(t)
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	c := s.NewClient("alice@example.com")
	c.MustSSOLogin() // the document is cached
	s.Clock.Advance(11 * time.Minute)

	ch, release := releaser(t)
	s.Provider.StallDiscovery(ch)
	client := *s.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	authorize := func(cl *http.Client) (int, error) {
		l := c.NewSSOLogin("web")
		resp, err := cl.Get(s.URL + strings.TrimPrefix(c.AuthorizeURL(l), strings.TrimRight(s.Config.Domain, "/")))
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}

	before := s.Provider.Discoveries.Load()
	var leader atomic.Int64
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		st, _ := authorize(&client)
		leader.Store(int64(st))
	}()
	waitFor(t, "the refetch to reach the provider", func() bool { return s.Provider.Discoveries.Load() > before })

	quick := client
	quick.Timeout = 3 * time.Second
	if st, err := authorize(&quick); err != nil || st != http.StatusFound {
		t.Fatalf("authorize while discovery is slow: %d %v (queued behind the fetch?)", st, err)
	}
	release()
	<-leaderDone
	if leader.Load() != http.StatusFound {
		t.Fatalf("the request that refreshed: %d", leader.Load())
	}
	if n := s.Provider.Discoveries.Load() - before; n != 1 {
		t.Fatalf("%d discovery fetches, want 1", n)
	}
}

// The same for the JWKS: a login whose key is cached completes while
// another request refreshes the key set.
func TestSlowJWKSDoesNotQueueOtherLogins(t *testing.T) {
	s := newSSO(t)
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	s.NewClient("alice@example.com").MustSSOLogin() // keys cached
	s.Clock.Advance(11 * time.Minute)

	ch, release := releaser(t)
	s.Provider.StallJWKS(ch)
	before := s.Provider.JWKSFetches.Load()
	first := s.NewClient("alice@example.com")
	var firstCode atomic.Value
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		firstCode.Store(first.SSOAuthorize("web").Code)
	}()
	waitFor(t, "the JWKS refetch to reach the provider", func() bool { return s.Provider.JWKSFetches.Load() > before })

	second := s.NewClient("alice@example.com")
	var secondLogin *testutil.SSOLogin
	secondDone := make(chan struct{})
	go func() {
		defer close(secondDone)
		secondLogin = second.SSOAuthorize("web")
	}()
	select {
	case <-secondDone:
	case <-time.After(5 * time.Second):
		t.Fatal("a login with a cached key queued behind the JWKS fetch")
	}
	if secondLogin.Code == "" {
		t.Fatalf("second login: %d %s", secondLogin.Final.StatusCode, secondLogin.Final.Header.Get("Location"))
	}
	release()
	<-firstDone
	if code, _ := firstCode.Load().(string); code == "" {
		t.Fatal("the login that refreshed the keys got no code")
	}
}
