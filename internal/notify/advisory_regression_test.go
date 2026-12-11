package notify_test

import (
	"context"
	"net/http"
	"net/netip"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// GHSA-x7m9-mv49-fv73 (CVE-2024-55225): login with a device verified only the
// access code of the auth request, not that the request was approved, came
// from the same address or belonged to the account. A request created for a
// victim then logged in as the victim. (Other users' requests and
// self-approval are covered in authreq_test.go and security_test.go.)
func TestAdvisoryAuthRequestLoginNeedsApprovalAndSameIP(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) {
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	})
	dev1 := login(t, srv, "alice@example.com")
	dev2 := secondDevice(t, dev1)
	atIP := func(ip string) map[string]string { return map[string]string{"Device-Type": "9", "X-Forwarded-For": ip} }
	create := func(ip string) *pendingDevice {
		p := &pendingDevice{srv: srv, c: dev1, priv: newRSAKey(), code: "a-long-enough-access-code-0123456789"}
		st, out := raw(t, srv, "POST", "/api/auth-requests", atIP(ip), map[string]any{
			"email": dev1.Email, "deviceIdentifier": dev1.DeviceID, "accessCode": p.code, "publicKey": p.priv.pub, "type": 0})
		if st != 200 {
			t.Fatalf("create: %d %v", st, out)
		}
		p.id, _ = out["id"].(string)
		return p
	}
	loginAt := func(p *pendingDevice, ip string) int {
		c := *dev1
		c.ExtraHeaders = http.Header{}
		c.ExtraHeaders.Set("X-Forwarded-For", ip)
		st, _ := c.Token(p.loginForm())
		return st
	}

	// Not approved: the access code alone is worth nothing.
	p := create("203.0.113.1")
	if st := loginAt(p, "203.0.113.1"); st == http.StatusOK {
		t.Fatal("logged in with an auth request nobody approved")
	}
	// Denied is not approved either.
	if st := dev2.PutJSON("/api/auth-requests/"+p.id, map[string]any{"deviceIdentifier": dev2.DeviceID, "requestApproved": false}, nil); st/100 != 2 {
		t.Fatalf("deny: %d", st)
	}
	if st := loginAt(p, "203.0.113.1"); st == http.StatusOK {
		t.Fatal("logged in with a denied auth request")
	}

	// Approved, but presented from another address than it was created from.
	p = create("203.0.113.1")
	dev2.MustPutJSON("/api/auth-requests/"+p.id, approveBody(dev2, p.priv.pub, t), nil)
	if st := loginAt(p, "198.51.100.7"); st == http.StatusOK {
		t.Fatal("logged in with an auth request from another address")
	}
	// The refused attempt does not burn it, and the same address works.
	if st := loginAt(p, "203.0.113.1"); st != http.StatusOK {
		t.Fatalf("login from the address that created the request: %d", st)
	}
	// Single use.
	if st := loginAt(p, "203.0.113.1"); st == http.StatusOK {
		t.Fatal("auth request used twice")
	}
}

// GHSA-96f7-78q5-j345: the subscription of the anonymous hub was a map keyed
// by the client's token with last-writer-wins, so a second connection with a
// known token evicted the owner's subscription and received (or suppressed)
// the login-with-device approval.
func TestAdvisoryAnonymousHubSameTokenDoesNotEvict(t *testing.T) {
	srv := testutil.NewServer(t)
	owner := srv.NewUser("owner@example.com")
	id := pendingAuthRequest(t, srv, owner.UserID)
	first, _, err := dialRaw(srv, "/notifications/anonymous-hub?Token="+id, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer first.CloseNow()
	handshake(t, first)
	second, _, err := dialRaw(srv, "/notifications/anonymous-hub?Token="+id, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer second.CloseNow()
	handshake(t, second)

	srv.Deps.Notifier.AuthResponse(context.Background(), "user-1", id, "dev-9")
	expectFirstID(t, first, id)
	expectFirstID(t, second, id)

	// Closing the later connection leaves the first one subscribed.
	second.CloseNow()
	srv.Deps.Notifier.AuthResponse(context.Background(), "user-1", id, "dev-9")
	expectFirstID(t, first, id)
}
