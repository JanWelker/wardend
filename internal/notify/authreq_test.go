package notify_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/testutil"
)

// raw sends an unauthenticated request like a not-yet-logged-in client.
func raw(t *testing.T, srv *testutil.Server, method, path string, hdr map[string]string, in any) (status int, result map[string]any) {
	t.Helper()
	var body *bytes.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	} else {
		body = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, srv.URL+path, body)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

var dev9 = map[string]string{"Device-Type": "9"}

// secondDevice logs the same account in from another device.
func secondDevice(t *testing.T, c *testutil.Client) *testutil.Client {
	t.Helper()
	d := *c
	d.DeviceID = crypto.NewUUID()
	d.AccessToken, d.RefreshToken = "", ""
	d.ExtraHeaders = http.Header{}
	d.MustLogin()
	return &d
}

type pendingDevice struct {
	srv  *testutil.Server
	c    *testutil.Client
	priv *rsaKey
	code string
	id   string
}

func (p *pendingDevice) loginForm() url.Values {
	f := p.c.LoginForm()
	f.Set("password", p.code)
	f.Set("auth_request", p.id)
	return f
}

// request is what device 1 (new, logged out) does: POST /api/auth-requests.
func request(t *testing.T, srv *testutil.Server, c *testutil.Client) *pendingDevice {
	t.Helper()
	p := &pendingDevice{srv: srv, c: c, priv: newRSAKey(), code: crypto.RandomToken(16)}
	st, out := raw(t, srv, "POST", "/api/auth-requests", dev9, map[string]any{
		"email": c.Email, "deviceIdentifier": c.DeviceID, "accessCode": p.code, "publicKey": p.priv.pub, "type": 0})
	if st != 200 {
		t.Fatalf("create: %d %v", st, out)
	}
	p.id, _ = out["id"].(string)
	return p
}

func (p *pendingDevice) poll(t *testing.T, code string, hdr map[string]string) (status int, body map[string]any) {
	t.Helper()
	return raw(t, p.srv, "GET", "/api/auth-requests/"+p.id+"/response?code="+url.QueryEscape(code), hdr, nil)
}

func approveBody(approver *testutil.Client, pubKey string, t *testing.T) map[string]any {
	t.Helper()
	enc, err := testutil.RSAEncrypt(pubKey, approver.UserKey.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"deviceIdentifier": approver.DeviceID, "key": enc, "requestApproved": true}
}

func TestAuthRequestFullFlow(t *testing.T) {
	srv := testutil.NewServer(t)
	hubOf(t, srv)
	dev1 := login(t, srv, "alice@example.com") // dev1's device row exists: a known device
	dev2 := secondDevice(t, dev1)

	// Device 2 listens on the authenticated hub, device 1 on the anonymous one.
	wsApprover := dial(t, srv, dev2.AccessToken)
	defer wsApprover.CloseNow()

	p := request(t, srv, dev1)
	arg := argOf(recv(t, wsApprover, 3*time.Second))
	if arg["Type"] != int64(15) || arg["ContextId"] != dev1.DeviceID || arg["Payload"].(map[string]any)["Id"] != p.id {
		t.Fatalf("approver push: %v", arg)
	}
	anon, _, err := dialRaw(srv, "/notifications/anonymous-hub?Token="+p.id, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer anon.CloseNow()
	handshake(t, anon)

	// Approver sees it pending and approves with the user key encrypted to the request key.
	var list struct {
		Data []map[string]any `json:"data"`
		Obj  string           `json:"object"`
	}
	dev2.MustGetJSON("/api/auth-requests/pending", &list)
	if len(list.Data) != 1 || list.Data[0]["id"] != p.id || list.Data[0]["requestDeviceType"] != "Chrome" || list.Data[0]["requestApproved"] != false {
		t.Fatalf("pending list: %v", list)
	}
	var got map[string]any
	dev2.MustGetJSON("/api/auth-requests/"+p.id, &got)
	if got["publicKey"] != p.priv.pub || got["object"] != "auth-request" || got["requestIpAddress"] != "127.0.0.1" {
		t.Fatalf("get: %v", got)
	}
	// Not approved yet: the poll shows requestApproved=false and no key.
	if st, out := p.poll(t, p.code, dev9); st != 200 || out["requestApproved"] != false || out["key"] != nil {
		t.Fatalf("early poll: %d %v", st, out)
	}
	// Login before approval is refused.
	if st, _ := dev1.Token(p.loginForm()); st != 400 {
		t.Fatalf("login before approval: %d", st)
	}

	var put map[string]any
	dev2.MustPutJSON("/api/auth-requests/"+p.id, approveBody(dev2, p.priv.pub, t), &put)
	if put["requestApproved"] != true || put["responseDate"] == nil {
		t.Fatalf("put: %v", put)
	}
	// Both hubs are told.
	if arg := argOf(recv(t, wsApprover, 3*time.Second)); arg["Type"] != int64(16) {
		t.Fatalf("approver response push: %v", arg)
	}
	amsg := recv(t, anon, 3*time.Second)
	if amsg[3] != "AuthRequestResponseRecieved" || argOf(amsg)["Payload"].(map[string]any)["Id"] != p.id {
		t.Fatalf("anonymous push: %v", amsg)
	}

	// Device 1 polls with its access code and decrypts the user key.
	st, out := p.poll(t, p.code, dev9)
	if st != 200 || out["requestApproved"] != true {
		t.Fatalf("poll: %d %v", st, out)
	}
	plain, err := testutil.RSADecrypt(p.priv.key, out["key"].(string))
	if err != nil || !bytes.Equal(plain, dev1.UserKey.Bytes()) {
		t.Fatalf("decrypted key mismatch: %v", err)
	}

	// Login with the auth request through identity.
	st, tok := dev1.Token(p.loginForm())
	if st != 200 || tok["access_token"] == nil {
		t.Fatalf("login: %d %v", st, tok)
	}
	// It works once only.
	if st, _ := dev1.Token(p.loginForm()); st != 400 {
		t.Fatalf("second login with the same request: %d", st)
	}
}

func TestAuthRequestWrongSecrets(t *testing.T) {
	srv := testutil.NewServer(t)
	dev1 := login(t, srv, "alice@example.com")
	dev2 := secondDevice(t, dev1)
	p := request(t, srv, dev1)
	dev2.MustPutJSON("/api/auth-requests/"+p.id, approveBody(dev2, p.priv.pub, t), nil)

	for name, tc := range map[string]struct {
		code string
		hdr  map[string]string
	}{
		"wrong code":        {"not-the-code", dev9},
		"empty code":        {"", dev9},
		"code hash itself":  {crypto.HashToken(p.code), dev9},
		"wrong device type": {p.code, map[string]string{"Device-Type": "2"}},
		"no device type":    {p.code, nil},
	} {
		if st, out := p.poll(t, tc.code, tc.hdr); st != 404 || out["key"] != nil {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}
	// Unknown id is indistinguishable.
	if st, _ := raw(t, srv, "GET", "/api/auth-requests/"+crypto.NewUUID()+"/response?code=x", dev9, nil); st != 404 {
		t.Errorf("unknown id: %d", st)
	}
	if st, _ := raw(t, srv, "GET", "/api/auth-requests/not-a-uuid/response?code=x", dev9, nil); st != 404 {
		t.Errorf("bad id: %d", st)
	}
	// Wrong access code cannot log in, and does not burn the request.
	f := p.loginForm()
	f.Set("password", "wrong")
	if st, _ := dev1.Token(f); st != 400 {
		t.Errorf("login with wrong code: %d", st)
	}
	if st, _ := dev1.Token(p.loginForm()); st != 200 {
		t.Errorf("login with right code after a failed attempt: %d", st)
	}
}

func TestAuthRequestAnsweredOnce(t *testing.T) {
	srv := testutil.NewServer(t)
	dev1 := login(t, srv, "alice@example.com")
	dev2 := secondDevice(t, dev1)

	// Deny deletes the request.
	p := request(t, srv, dev1)
	body := map[string]any{"deviceIdentifier": dev2.DeviceID, "key": "", "requestApproved": false}
	if st := dev2.PutJSON("/api/auth-requests/"+p.id, body, nil); st != 200 {
		t.Fatalf("deny: %d", st)
	}
	if st := dev2.GetJSON("/api/auth-requests/"+p.id, nil); st != 404 {
		t.Errorf("denied request still readable: %d", st)
	}
	if st, _ := p.poll(t, p.code, dev9); st != 404 {
		t.Errorf("denied request pollable: %d", st)
	}
	if st := dev2.PutJSON("/api/auth-requests/"+p.id, approveBody(dev2, p.priv.pub, t), nil); st != 404 {
		t.Errorf("approving a denied request: %d", st)
	}

	// A second answer after approval is refused and cannot swap the key.
	p = request(t, srv, dev1)
	dev2.MustPutJSON("/api/auth-requests/"+p.id, approveBody(dev2, p.priv.pub, t), nil)
	if st := dev2.PutJSON("/api/auth-requests/"+p.id, approveBody(dev2, p.priv.pub, t), nil); st != 400 {
		t.Errorf("second approval: %d", st)
	}
	if st := dev2.PutJSON("/api/auth-requests/"+p.id, map[string]any{"deviceIdentifier": dev2.DeviceID, "requestApproved": false}, nil); st != 400 {
		t.Errorf("deny after approval: %d", st)
	}

	// The answering device must be the authenticated one; approval needs a key.
	p = request(t, srv, dev1)
	b := approveBody(dev2, p.priv.pub, t)
	b["deviceIdentifier"] = dev1.DeviceID
	if st := dev2.PutJSON("/api/auth-requests/"+p.id, b, nil); st != 404 {
		t.Errorf("spoofed device id: %d", st)
	}
	b = approveBody(dev2, p.priv.pub, t)
	b["key"] = ""
	if st := dev2.PutJSON("/api/auth-requests/"+p.id, b, nil); st != 400 {
		t.Errorf("approval without key: %d", st)
	}
}

func TestAuthRequestExpiry(t *testing.T) {
	srv := testutil.NewServer(t)
	dev1 := login(t, srv, "alice@example.com")
	dev2 := secondDevice(t, dev1)

	// 5 minutes after creation the approval no longer logs in.
	p := request(t, srv, dev1)
	dev2.MustPutJSON("/api/auth-requests/"+p.id, approveBody(dev2, p.priv.pub, t), nil)
	srv.Clock.Advance(5*time.Minute + time.Second)
	if st, _ := dev1.Token(p.loginForm()); st != 400 {
		t.Errorf("login after 5 minutes: %d", st)
	}
	// Tokens of dev2 are still valid? (access tokens last longer than 5 minutes)
	if st, _ := p.poll(t, p.code, dev9); st != 200 {
		t.Errorf("poll within 15 minutes: %d", st)
	}

	// 15 minutes: gone for everybody, and unanswerable.
	p2 := request(t, srv, dev1)
	srv.Clock.Advance(15*time.Minute + time.Second)
	if st := dev2.GetJSON("/api/auth-requests/"+p2.id, nil); st != 404 {
		t.Errorf("expired get: %d", st)
	}
	if st := dev2.PutJSON("/api/auth-requests/"+p2.id, approveBody(dev2, p2.priv.pub, t), nil); st != 404 {
		t.Errorf("expired put: %d", st)
	}
	if st, _ := p2.poll(t, p2.code, dev9); st != 404 {
		t.Errorf("expired poll: %d", st)
	}
	var list struct{ Data []any }
	dev2.MustGetJSON("/api/auth-requests", &list)
	if len(list.Data) != 0 {
		t.Errorf("expired request listed: %v", list.Data)
	}

	// The purge removes the rows.
	n, err := srv.Deps.Store.PurgeAuthRequests(context.Background(), srv.Deps.Now().Add(-15*time.Minute))
	if err != nil || n < 1 {
		t.Errorf("purge: n=%d err=%v", n, err)
	}
	found := false
	for _, name := range srv.Deps.Jobs.Names() {
		found = found || name == "purge-auth-requests"
	}
	if !found {
		t.Error("purge job not scheduled")
	}
}

func TestAuthRequestCrossUser(t *testing.T) {
	srv := testutil.NewServer(t)
	aliceDev := login(t, srv, "alice@example.com")
	aliceDev2 := secondDevice(t, aliceDev)
	bob := login(t, srv, "bob@example.com")

	p := request(t, srv, aliceDev)
	if st := bob.GetJSON("/api/auth-requests/"+p.id, nil); st != 404 {
		t.Errorf("bob reads alice's request: %d", st)
	}
	if st := bob.PutJSON("/api/auth-requests/"+p.id, approveBody(bob, p.priv.pub, t), nil); st != 404 {
		t.Errorf("bob approves alice's request: %d", st)
	}
	if st := bob.PutJSON("/api/auth-requests/"+p.id, map[string]any{"deviceIdentifier": bob.DeviceID, "requestApproved": false}, nil); st != 404 {
		t.Errorf("bob denies alice's request: %d", st)
	}
	var list struct{ Data []any }
	bob.MustGetJSON("/api/auth-requests/pending", &list)
	if len(list.Data) != 0 {
		t.Errorf("bob lists alice's requests: %v", list.Data)
	}
	// Alice's request is untouched; the unauthenticated endpoints need auth.
	var got map[string]any
	aliceDev2.MustGetJSON("/api/auth-requests/"+p.id, &got)
	if got["requestApproved"] != false {
		t.Errorf("request changed: %v", got)
	}
	for _, path := range []string{"/api/auth-requests", "/api/auth-requests/pending", "/api/auth-requests/" + p.id} {
		if st, _ := raw(t, srv, "GET", path, dev9, nil); st != 401 {
			t.Errorf("GET %s unauthenticated: %d", path, st)
		}
	}
	if st, _ := raw(t, srv, "PUT", "/api/auth-requests/"+p.id, nil, map[string]any{"requestApproved": false}); st != 401 {
		t.Errorf("PUT unauthenticated: %d", st)
	}

	// Bob cannot log in with alice's approved request either.
	aliceDev2.MustPutJSON("/api/auth-requests/"+p.id, approveBody(aliceDev2, p.priv.pub, t), nil)
	f := bob.LoginForm()
	f.Set("password", p.code)
	f.Set("auth_request", p.id)
	if st, _ := bob.Token(f); st != 400 {
		t.Errorf("bob logs in with alice's request: %d", st)
	}
}

// The answer to POST does not depend on whether the account or device exists.
func TestAuthRequestDoesNotRevealAccounts(t *testing.T) {
	srv := testutil.NewServer(t)
	dev1 := login(t, srv, "alice@example.com")
	pub := newRSAKey().pub
	post := func(email, device string, hdr map[string]string) (int, map[string]any) {
		return raw(t, srv, "POST", "/api/auth-requests", hdr, map[string]any{
			"email": email, "deviceIdentifier": device, "accessCode": "code", "publicKey": pub})
	}
	keys := func(m map[string]any) string {
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		return strings.Join(sortStrings(ks), ",")
	}
	stReal, actual := post("alice@example.com", dev1.DeviceID, dev9)
	cases := map[string]func() (int, map[string]any){
		"unknown email":  func() (int, map[string]any) { return post("nobody@example.com", dev1.DeviceID, dev9) },
		"unknown device": func() (int, map[string]any) { return post("alice@example.com", crypto.NewUUID(), dev9) },
		"wrong device type": func() (int, map[string]any) {
			return post("alice@example.com", dev1.DeviceID, map[string]string{"Device-Type": "3"})
		},
		"upper-case address": func() (int, map[string]any) { return post("ALICE@example.com", dev1.DeviceID, dev9) },
	}
	for name, f := range cases {
		st, out := f()
		if st != stReal || keys(out) != keys(actual) || out["id"] == nil || out["object"] != "auth-request" {
			t.Errorf("%s: %d %v differs from the real answer %d %v", name, st, out, stReal, actual)
		}
	}
	// Only the real requests (first and the upper-case one) were stored.
	var list struct{ Data []any }
	dev1.MustGetJSON("/api/auth-requests/pending", &list)
	if len(list.Data) != 2 {
		t.Errorf("stored %d requests, want 2", len(list.Data))
	}
	// A fake id cannot be polled or logged in with.
	_, fake := post("nobody@example.com", dev1.DeviceID, dev9)
	if st, _ := raw(t, srv, "GET", "/api/auth-requests/"+fake["id"].(string)+"/response?code=code", dev9, nil); st != 404 {
		t.Errorf("fake id pollable: %d", st)
	}
	// Malformed input is rejected the same for everybody.
	if st, _ := raw(t, srv, "POST", "/api/auth-requests", dev9, map[string]any{"email": "alice@example.com", "deviceIdentifier": "x", "accessCode": "c", "publicKey": pub}); st != 400 {
		t.Errorf("bad device id: %d", st)
	}
	if st, _ := raw(t, srv, "POST", "/api/auth-requests", dev9, map[string]any{"email": "alice@example.com", "deviceIdentifier": dev1.DeviceID, "accessCode": "c", "publicKey": strings.Repeat("A", 5000)}); st != 400 {
		t.Errorf("huge public key: %d", st)
	}
}

func TestAuthRequestPendingCapAndRateLimit(t *testing.T) {
	srv := testutil.NewServer(t)
	dev1 := login(t, srv, "alice@example.com")
	for i := 0; i < 15; i++ {
		request(t, srv, dev1)
	}
	var list struct{ Data []any }
	dev1.MustGetJSON("/api/auth-requests/pending", &list)
	if len(list.Data) != 10 {
		t.Errorf("pending %d, want the cap of 10", len(list.Data))
	}
}

func TestAuthRequestUnauthenticatedRateLimited(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.UnauthRateLimit = config.RateLimit{PerMinute: 1, Burst: 3} })
	pub := newRSAKey().pub
	var last int
	for i := 0; i < 6; i++ {
		last, _ = raw(t, srv, "POST", "/api/auth-requests", dev9, map[string]any{
			"email": "nobody@example.com", "deviceIdentifier": crypto.NewUUID(), "accessCode": "c", "publicKey": pub})
	}
	if last != 429 {
		t.Errorf("POST not rate limited: %d", last)
	}
	if st, _ := raw(t, srv, "GET", "/api/auth-requests/"+crypto.NewUUID()+"/response?code=x", dev9, nil); st != 429 {
		t.Errorf("response poll not rate limited: %d", st)
	}
}
