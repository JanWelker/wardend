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
	ssoFails(t, c)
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

func TestSetPasswordDoesNotAcceptOrgInvitations(t *testing.T) {
	s := newSSO(t, func(c *config.Config) { c.SSO.SignupsAllowed = false })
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

	// SSO signups are closed, but the invitation lets carol in.
	s.Provider.SetUser(user("sub-3", "carol@example.com"))
	carol := s.NewClient("carol@example.com")
	carol.MustSSOLogin()
	carol.MustSetSSOPassword()
	ms, err := s.Deps.Store.ListUserMemberships(context.Background(), carol.UserID)
	if err != nil || len(ms) != 1 {
		t.Fatalf("memberships %v %v", ms, err)
	}
	if ms[0].Status != model.MembershipInvited {
		t.Fatalf("membership status %v: accepted without the user's consent", ms[0].Status)
	}
}
