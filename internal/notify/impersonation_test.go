package notify_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/testutil"
)

// mailOn configures SMTP, so the server sends ("mail enabled") into the
// recording mailer.
func mailOn(c *config.Config) { c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com" }

// impersonation is the issue #9 attack. The thief holds only the access
// token of the victim's device A (no master password, no user key). It
// lists the account's devices, creates an auth request claiming the
// victim's other device B, approves it with A's token (a random key
// encrypted to the request key: the thief has no user key), polls the
// answer and logs in as B to obtain a refresh token.
type impersonation struct {
	created  bool // the request reached the approver (not the anti-enumeration fake)
	approved int  // status of the approval
	login    int  // status of the token request
}

func impersonate(t *testing.T, srv *testutil.Server, stolenA, victimB *testutil.Client) impersonation {
	t.Helper()
	thiefA := srv.NewClient(stolenA.Email)
	thiefA.AccessToken, thiefA.DeviceID = stolenA.AccessToken, stolenA.DeviceID
	var devs struct {
		Data []struct {
			Identifier string `json:"identifier"`
		} `json:"data"`
	}
	thiefA.MustGetJSON("/api/devices", &devs)
	found := false
	for _, d := range devs.Data {
		found = found || d.Identifier == victimB.DeviceID
	}
	if !found {
		t.Fatal("device B not listed")
	}

	asB := *victimB
	asB.AccessToken, asB.RefreshToken = "", ""
	asB.ExtraHeaders = http.Header{}
	p := request(t, srv, &asB)

	var res impersonation
	var pending struct {
		Data []map[string]any `json:"data"`
	}
	thiefA.MustGetJSON("/api/auth-requests/pending", &pending)
	for _, r := range pending.Data {
		res.created = res.created || r["id"] == p.id
	}
	junk, err := testutil.RSAEncrypt(p.priv.pub, crypto.RandomBytes(64))
	if err != nil {
		t.Fatal(err)
	}
	res.approved = thiefA.PutJSON("/api/auth-requests/"+p.id, map[string]any{
		"deviceIdentifier": thiefA.DeviceID, "key": junk, "requestApproved": true}, nil)
	res.login, _ = asB.Token(p.loginForm())
	return res
}

// A device that is online (authenticated hub connection) cannot be claimed
// by an auth request; once it is offline the attack can no longer be told
// apart from a real login, but the account is mailed and B's old session ends.
func TestStolenAccessTokenCannotImpersonateConnectedDevice(t *testing.T) {
	srv := testutil.NewServer(t, mailOn)
	hub := hubOf(t, srv)
	devA := login(t, srv, "victim@example.com")
	devB := secondDevice(t, devA)

	ws := dial(t, srv, devB.AccessToken)
	waitFor(t, func() bool { return hub.DeviceConnected(devB.UserID, devB.DeviceID) })
	res := impersonate(t, srv, devA, devB)
	if res.created || res.approved == http.StatusOK || res.login == http.StatusOK {
		t.Fatalf("impersonating a connected device: %+v", res)
	}
	if _, ok := srv.Mailer.Last("AuthRequestLogin", devA.Email); ok {
		t.Fatal("login mail without a login")
	}

	// Offline and idle: the server cannot tell the thief from the owner.
	ws.CloseNow()
	waitFor(t, func() bool { return !hub.DeviceConnected(devB.UserID, devB.DeviceID) })
	res = impersonate(t, srv, devA, devB)
	if !res.created || res.approved != http.StatusOK || res.login != http.StatusOK {
		t.Fatalf("dormant device: %+v", res)
	}
	m, ok := srv.Mailer.Last("AuthRequestLogin", devA.Email)
	if !ok || m.Args["approverType"] != devA.DeviceType || m.Args["deviceType"] != 9 || m.Args["ip"] != "127.0.0.1" {
		t.Fatalf("approved login not mailed: %v %v", ok, m)
	}
	// The impersonated device's own session is replaced, which the owner notices.
	if st, _ := devB.Refresh(); st == http.StatusOK {
		t.Fatal("device B's previous refresh token still works")
	}
}

// A device that used its refresh token within the live window is running,
// so it is not waiting on a login screen: claims to be it are refused, at
// creation and again at the token grant.
func TestStolenAccessTokenCannotImpersonateRecentlyActiveDevice(t *testing.T) {
	srv := testutil.NewServer(t, mailOn)
	devA := login(t, srv, "victim@example.com")
	devB := secondDevice(t, devA)
	if st, out := devB.Refresh(); st != http.StatusOK {
		t.Fatalf("refresh: %d %v", st, out)
	}
	if res := impersonate(t, srv, devA, devB); res.created || res.login == http.StatusOK {
		t.Fatalf("impersonating an active device: %+v", res)
	}

	// Created while B is idle, B becomes active before the thief logs in.
	srv.Clock.Advance(6 * time.Minute)
	asB := *devB
	asB.AccessToken, asB.RefreshToken = "", ""
	p := request(t, srv, &asB)
	if st := devA.PutJSON("/api/auth-requests/"+p.id, approveBody(devA, p.priv.pub, t), nil); st != http.StatusOK {
		t.Fatalf("approve: %d", st)
	}
	if st, out := devB.Refresh(); st != http.StatusOK {
		t.Fatalf("refresh: %d %v", st, out)
	}
	if st, _ := asB.Token(p.loginForm()); st == http.StatusOK {
		t.Fatal("login as a device that became active")
	}
	if _, ok := srv.Mailer.Last("AuthRequestLogin", devA.Email); ok {
		t.Fatal("login mail without a login")
	}
}

// The legitimate flow with real client crypto mails the account about the
// login, naming the approving device.
func TestAuthRequestLoginMailed(t *testing.T) {
	srv := testutil.NewServer(t, mailOn)
	dev1 := login(t, srv, "alice@example.com")
	dev2 := secondDevice(t, dev1)
	p := request(t, srv, dev1)
	dev2.MustPutJSON("/api/auth-requests/"+p.id, approveBody(dev2, p.priv.pub, t), nil)
	st, out := p.poll(t, p.code, dev9)
	if st != http.StatusOK {
		t.Fatalf("poll: %d", st)
	}
	if plain, err := testutil.RSADecrypt(p.priv.key, out["key"].(string)); err != nil || !bytes.Equal(plain, dev1.UserKey.Bytes()) {
		t.Fatalf("decrypt: %v", err)
	}
	if _, ok := srv.Mailer.Last("AuthRequestLogin", dev1.Email); ok {
		t.Fatal("mailed before the login")
	}
	if st, out := dev1.Token(p.loginForm()); st != http.StatusOK {
		t.Fatalf("login: %d %v", st, out)
	}
	m, ok := srv.Mailer.Last("AuthRequestLogin", dev1.Email)
	if !ok || m.Args["approverName"] != "test" || m.Args["approverType"] != 9 || m.Args["deviceType"] != 9 {
		t.Fatalf("mail: %v %v", ok, m)
	}
	// Other users get nothing.
	bob := srv.NewUser("bob@example.com")
	if _, ok := srv.Mailer.Last("AuthRequestLogin", bob.Email); ok {
		t.Fatal("mail to another user")
	}
}

func spki(t *testing.T, k any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestAuthRequestPublicKeyValidated(t *testing.T) {
	srv := testutil.NewServer(t)
	dev1 := login(t, srv, "alice@example.com")
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, pub := range map[string]string{
		"not base64": "!!!", "not DER": base64.StdEncoding.EncodeToString(crypto.RandomBytes(300)),
		"RSA-1024": spki(t, &small.PublicKey), "ECDSA": spki(t, &ec.PublicKey), "empty": "",
	} {
		st, _ := raw(t, srv, "POST", "/api/auth-requests", dev9, map[string]any{"email": dev1.Email,
			"deviceIdentifier": dev1.DeviceID, "accessCode": "c", "publicKey": pub})
		if st != http.StatusBadRequest {
			t.Errorf("%s: %d", name, st)
		}
	}
}

func TestAuthRequestApprovalKeyShape(t *testing.T) {
	srv := testutil.NewServer(t)
	dev1 := login(t, srv, "alice@example.com")
	dev2 := secondDevice(t, dev1)
	p := request(t, srv, dev1)

	validMPH, err := testutil.RSAEncrypt(p.priv.pub, []byte(dev2.PasswordHash()))
	if err != nil {
		t.Fatal(err)
	}
	pub := p.priv.key.PublicKey
	tooBig := "4." + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, pub.Size()))
	tooLong := "4." + base64.StdEncoding.EncodeToString(crypto.RandomBytes(pub.Size()*2))
	short := "4." + base64.StdEncoding.EncodeToString(crypto.RandomBytes(pub.Size()-1))

	cases := []struct {
		name string
		key  string
		mph  any
	}{
		{"ciphertext not below modulus", tooBig, nil},
		{"two blocks", tooLong, nil},
		{"short block", short, nil},
		{"AES EncString", dev2.UserKey.EncryptString("x"), nil},
		{"oversized", "4." + string(bytes.Repeat([]byte("A"), 100_000)), nil},
		{"malformed master password hash", "", "not-encrypted"},
		{"oversized master password hash", "", "4." + string(bytes.Repeat([]byte("A"), 5000))},
	}
	for _, c := range cases {
		body := approveBody(dev2, p.priv.pub, t)
		if c.key != "" {
			body["key"] = c.key
		}
		if c.mph != nil {
			body["masterPasswordHash"] = c.mph
		}
		if st := dev2.PutJSON("/api/auth-requests/"+p.id, body, nil); st != http.StatusBadRequest {
			t.Errorf("%s: %d", c.name, st)
		}
	}
	// Not covered, by design: a well-formed ciphertext of the wrong
	// plaintext (or for another key of the same size) is indistinguishable.

	body := approveBody(dev2, p.priv.pub, t)
	body["masterPasswordHash"] = validMPH
	if st := dev2.PutJSON("/api/auth-requests/"+p.id, body, nil); st != http.StatusOK {
		t.Fatalf("valid approval with encrypted master password hash: %d", st)
	}
}

func TestAuthRequestApprovalsRateLimitedPerUser(t *testing.T) {
	srv := testutil.NewServer(t)
	dev1 := login(t, srv, "alice@example.com")
	dev2 := secondDevice(t, dev1)
	bob := login(t, srv, "bob@example.com")
	bob2 := secondDevice(t, bob)

	approve := func(req, approver *testutil.Client) int {
		p := request(t, srv, req)
		return approver.PutJSON("/api/auth-requests/"+p.id, approveBody(approver, p.priv.pub, t), nil)
	}
	for i := 0; i < 5; i++ {
		if st := approve(dev1, dev2); st != http.StatusOK {
			t.Fatalf("approval %d: %d", i, st)
		}
	}
	if st := approve(dev1, dev2); st != http.StatusTooManyRequests {
		t.Fatalf("6th approval within the hour: %d", st)
	}
	// Per user: bob is unaffected.
	if st := approve(bob, bob2); st != http.StatusOK {
		t.Fatalf("other user's approval: %d", st)
	}
	// Denials are not limited.
	p := request(t, srv, dev1)
	if st := dev2.PutJSON("/api/auth-requests/"+p.id, map[string]any{"deviceIdentifier": dev2.DeviceID, "requestApproved": false}, nil); st != http.StatusOK {
		t.Fatalf("deny: %d", st)
	}
	srv.Clock.Advance(13 * time.Minute)
	if st := approve(dev1, dev2); st != http.StatusOK {
		t.Fatalf("approval after refill: %d", st)
	}
}
