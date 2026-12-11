package sso_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

func TestFlowHeaders(t *testing.T) {
	s := newSSO(t)
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	c := s.NewClient("alice@example.com")
	l := c.NewSSOLogin("web")
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(u string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	check := func(what string, h http.Header) {
		t.Helper()
		if h.Get("Referrer-Policy") != "no-referrer" || h.Get("Cross-Origin-Opener-Policy") != "same-origin" ||
			!strings.HasPrefix(h.Get("Content-Security-Policy"), "default-src 'none'") || h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s headers: %v", what, h)
		}
	}
	u, _ := url.Parse(c.AuthorizeURL(l))
	resp := get(s.URL + u.RequestURI())
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %d", resp.StatusCode)
	}
	check("authorize", resp.Header)

	l = c.NewSSOLogin("web")
	c.Browse(l, c.AuthorizeURL(l))
	if l.Code == "" {
		t.Fatal("no code")
	}
	check("callback", l.Final.Header)
	// The client gets the code in the query of its own redirect URI, never
	// in a fragment.
	loc, _ := l.Final.Location()
	if loc.Fragment != "" || loc.Query().Get("code") == "" || !strings.HasPrefix(loc.String(), l.RedirectURI+"?") {
		t.Fatalf("callback redirect %s", loc.Redacted())
	}

	// The error page reflects nothing.
	resp = get(s.URL + "/identity/connect/oidc-signin?state=%3Cscript%3E&error=%3Cb%3Ex")
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || strings.Contains(string(b), "<script>") || strings.Contains(string(b), "<b>") {
		t.Fatalf("error page: %d %s", resp.StatusCode, b)
	}
	check("error page", resp.Header)
}

func TestPrevalidateRevealsNothing(t *testing.T) {
	s := newSSO(t)
	anon := s.NewClient("x@example.com")
	var shapes []string
	for _, hint := range []string{"", "unknown", "00000000-01DC-01DC-01DC-000000000000", "<script>", "example.com"} {
		var out map[string]any
		st := anon.GetJSON("/identity/sso/prevalidate?domainHint="+url.QueryEscape(hint), &out)
		tok, _ := out["token"].(string)
		shapes = append(shapes, strconv.Itoa(st)+" "+strconv.Itoa(len(out))+" "+strconv.Itoa(len(tok)))
	}
	for _, sh := range shapes {
		if sh != shapes[0] || !strings.HasPrefix(sh, "200 ") {
			t.Fatalf("prevalidate answers differ: %v", shapes)
		}
	}
	var answers []string
	for _, email := range []string{"x@example.com", "owner@example.org", "", "nope"} {
		resp := anon.Do("POST", "/api/organizations/domain/sso/verified", map[string]any{"email": email})
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		answers = append(answers, strconv.Itoa(resp.StatusCode)+string(b))
	}
	for _, a := range answers {
		if a != answers[0] {
			t.Fatalf("sso/verified answers differ: %q", answers)
		}
	}
}

func TestATHash(t *testing.T) {
	s := newSSO(t)
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	c := s.NewClient("alice@example.com")
	c.MustSSOLogin() // the fake sends a correct at_hash
	s.Provider.Mutate(func(_, cl map[string]any) { cl["at_hash"] = "AAAAAAAAAAAAAAAAAAAAAA" })
	providerFails(t, c)
}

func TestSSOChainHasAbsoluteLifetime(t *testing.T) {
	s := newSSO(t, func(c *config.Config) { c.RefreshChainLifetime = 3 * time.Hour })
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	c := s.NewClient("alice@example.com")
	c.MustSSOLogin()
	for range 2 {
		s.Clock.Advance(time.Hour)
		if st, _ := c.Refresh(); st != http.StatusOK {
			t.Fatalf("refresh: %d", st)
		}
	}
	s.Clock.Advance(90 * time.Minute)
	if st, _ := c.Refresh(); st != http.StatusBadRequest {
		t.Fatalf("refresh past the chain lifetime: %d", st)
	}
}

// SSO provisioning and linking never move a membership past Invited: only
// the invited user's own accept request with the invitation token does
// (PR #85). Covers the invited placeholder linked through the invitation
// (SSO signups closed) and through open SSO signups, then set-password.
func TestSSONeverAcceptsOrgInvitations(t *testing.T) {
	for _, signups := range []bool{false, true} {
		t.Run("signups "+strconv.FormatBool(signups), func(t *testing.T) {
			s := newSSO(t, func(c *config.Config) { c.SSO.SignupsAllowed = signups })
			owner := s.NewUser("owner@example.com")
			k := testutil.NewSymmetricKey()
			wrapped, err := testutil.RSAEncrypt(owner.PublicKey, k.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			rk := testutil.NewRSAKey()
			var org map[string]any
			owner.MustPostJSON("/api/organizations", map[string]any{
				"name": "Org", "billingEmail": owner.Email, "collectionName": k.EncryptString("Default"), "key": wrapped,
				"keys": map[string]any{"publicKey": testutil.PublicKeyB64(rk), "encryptedPrivateKey": k.Encrypt(testutil.PrivateKeyDER(rk))},
			}, &org)
			owner.MustPostJSON("/api/organizations/"+org["id"].(string)+"/users/invite",
				map[string]any{"emails": []string{"carol@example.com"}, "type": 2, "collections": []any{}}, nil)

			s.Provider.SetUser(user("sub-3", "carol@example.com"))
			carol := s.NewClient("carol@example.com")
			invited := func(step string) {
				t.Helper()
				ms, err := s.Deps.Store.ListUserMemberships(context.Background(), carol.UserID)
				if err != nil || len(ms) != 1 {
					t.Fatalf("%s: memberships %v %v", step, ms, err)
				}
				if ms[0].Status != model.MembershipInvited {
					t.Fatalf("%s: membership status %v: accepted without the user's accept request", step, ms[0].Status)
				}
			}
			carol.MustSSOLogin()
			invited("after the SSO login")
			carol.MustSetSSOPassword()
			invited("after set-password")
			carol.MustSSOLogin()
			invited("after a second SSO login")
		})
	}
}

// B1: authorize is anonymous, so it must not cost wardend storage or count
// against anything every login depends on. Many started logins leave no
// rows, and a real login still goes through.
func TestAuthorizeStoresNothing(t *testing.T) {
	s := newSSO(t, func(c *config.Config) { c.UnauthRateLimit = config.RateLimit{PerMinute: 1e6, Burst: 1000} })
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	c := s.NewClient("alice@example.com")
	noRedirect := *s.Client()
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for range 200 {
		l := c.NewSSOLogin("web")
		u := s.URL + strings.TrimPrefix(c.AuthorizeURL(l), strings.TrimRight(s.Config.Domain, "/"))
		resp, err := noRedirect.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("authorize: %d", resp.StatusCode)
		}
	}
	if n := ssoAuthRows(t, s.Server); n != 0 {
		t.Fatalf("%d rows after anonymous authorize requests", n)
	}
	c.MustSSOLogin()
}

// The pending login cookie is sealed: a changed one is refused, and a
// replayed callback with the cookie put back is refused by the single use
// of the provider state.
func TestPendingCookie(t *testing.T) {
	s := newSSO(t)
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	c := s.NewClient("alice@example.com")
	domain, _ := url.Parse(strings.TrimRight(s.Config.Domain, "/") + "/identity/connect/")
	pending := func(l *testutil.SSOLogin) *http.Cookie {
		t.Helper()
		for _, ck := range l.Jar.Cookies(domain) {
			if ck.Name == "WARDEND_SSO_PENDING" {
				return ck
			}
		}
		t.Fatal("no pending login cookie")
		return nil
	}
	put := func(l *testutil.SSOLogin, v string) {
		l.Jar.SetCookies(domain, []*http.Cookie{{Name: "WARDEND_SSO_PENDING", Value: v, Path: domain.Path}})
	}

	t.Run("tampered", func(t *testing.T) {
		l := c.NewSSOLogin("web")
		cb := browseToProvider(t, c, l)
		b := []byte(pending(l).Value)
		if b[len(b)/2] == 'A' {
			b[len(b)/2] = 'B'
		} else {
			b[len(b)/2] = 'A'
		}
		put(l, string(b))
		c.Browse(l, cb)
		if l.Code != "" || l.Final.StatusCode != http.StatusBadRequest {
			t.Fatalf("tampered cookie: %d %s", l.Final.StatusCode, l.Final.Header.Get("Location"))
		}
	})
	t.Run("replayed with the cookie", func(t *testing.T) {
		_ = ssoAuthRows(t, s.Server)
		l := c.NewSSOLogin("web")
		cb := browseToProvider(t, c, l)
		v := pending(l).Value
		c.Browse(l, cb)
		if l.Code == "" {
			t.Fatalf("callback: %d", l.Final.StatusCode)
		}
		l2 := *l
		l2.Code = ""
		put(&l2, v)
		c.Browse(&l2, cb)
		// Refused by the state's single use, or before that by the provider
		// (its code is single use too): either way no second code.
		if l2.Code != "" {
			t.Fatalf("replayed callback: %d %s", l2.Final.StatusCode, l2.Final.Header.Get("Location"))
		}
		if n := ssoAuthRows(t, s.Server); n != 1 {
			t.Fatalf("%d rows, want 1", n)
		}
	})
}
