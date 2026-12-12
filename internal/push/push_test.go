package push_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/push"
	"github.com/JanWelker/wardend/internal/store"
	"github.com/JanWelker/wardend/internal/testutil"
)

const (
	testInstallID  = "5b1f3a9e-8c2d-4a7e-9d10-0f6c2b7a1e44"
	testInstallKey = "INSTALLATION-KEY-secret-value"
	pushTokenA     = "fcm-device-token-SECRET-aaaa"
)

// fakeRelay is a fake Bitwarden identity server and push relay.
type fakeRelay struct {
	t        *testing.T
	identity *httptest.Server
	relay    *httptest.Server

	mu         sync.Mutex
	tokenForms []url.Values
	tokenSeq   int
	reqs       []relayReq
	attempts   int
	// relayStatus decides the answer for relay attempt n (1-based); nil = 200.
	relayStatus func(n int, r *http.Request) int
	identStatus int // 0 = 200
	expiresIn   int
	block       chan struct{} // if set, relay requests wait for it to close
}

type relayReq struct {
	Path   string
	Auth   string
	Status int
	Body   map[string]any
}

func newFakeRelay(t *testing.T) *fakeRelay {
	t.Helper()
	f := &fakeRelay{t: t, expiresIn: 3600}
	f.identity = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		f.tokenForms = append(f.tokenForms, r.PostForm)
		f.tokenSeq++
		n, st, exp := f.tokenSeq, f.identStatus, f.expiresIn
		f.mu.Unlock()
		if r.URL.Path != "/connect/token" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if st != 0 {
			w.WriteHeader(st)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("access-tok-%d", n), "expires_in": exp, "token_type": "Bearer"})
	}))
	f.relay = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		f.mu.Lock()
		f.attempts++
		n, hook, blk := f.attempts, f.relayStatus, f.block
		f.mu.Unlock()
		if blk != nil {
			<-blk
		}
		st := http.StatusOK
		if hook != nil {
			st = hook(n, r)
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, relayReq{Path: r.URL.Path, Auth: r.Header.Get("Authorization"), Status: st, Body: body})
		f.mu.Unlock()
		w.WriteHeader(st)
	}))
	t.Cleanup(func() { f.identity.Close(); f.relay.Close() })
	return f
}

func (f *fakeRelay) ok() []relayReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []relayReq
	for _, r := range f.reqs {
		if r.Status == 200 {
			out = append(out, r)
		}
	}
	return out
}

func (f *fakeRelay) counts() (tokens, attempts int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokenSeq, f.attempts
}

func (f *fakeRelay) waitOK(n int) []relayReq {
	f.t.Helper()
	var got []relayReq
	waitFor(f.t, func() bool { got = f.ok(); return len(got) >= n }, fmt.Sprintf("%d relay requests", n))
	return got
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type env struct {
	srv  *testutil.Server
	fake *fakeRelay
	p    *push.Pusher
	logs *syncBuf
}

// newEnv starts a server without the push module and installs the push
// client against the fake relay (the loopback http hook is only reachable
// from Go code).
func newEnv(t *testing.T, mod func(*push.Settings)) *env {
	t.Helper()
	f := newFakeRelay(t)
	srv := testutil.NewServerWith(t, testutil.Options{SkipModules: []string{"push"}})
	logs := &syncBuf{}
	srv.Deps.Log = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	s := push.Settings{
		Enabled: true, InstallationID: testInstallID, InstallationKey: testInstallKey,
		RelayURI: f.relay.URL, IdentityURI: f.identity.URL, AllowLoopbackHTTP: true,
		Backoff: 5 * time.Millisecond, MaxAttempts: 3,
	}
	if mod != nil {
		mod(&s)
	}
	p, err := push.Install(srv.Deps, s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = p.Close(ctx)
	})
	return &env{srv: srv, fake: f, p: p, logs: logs}
}

// mobile returns a registered and logged in Android client.
func (e *env) mobile(email string) *testutil.Client {
	c := e.srv.NewClient(email)
	c.DeviceType = model.DeviceAndroid
	c.MustRegister()
	c.MustLogin()
	return c
}

func (e *env) device(c *testutil.Client) *model.Device {
	e.srv.T.Helper()
	d, err := e.srv.Deps.Store.GetDevice(context.Background(), c.DeviceID, c.UserID)
	if err != nil {
		e.srv.T.Fatal(err)
	}
	return d
}

func setToken(c *testutil.Client, tok string) int {
	return c.PutJSON("/api/devices/identifier/"+c.DeviceID+"/token", map[string]any{"pushToken": tok}, nil)
}

// drain closes the pusher, which returns only after every queued job (retries
// included) has run, so what the fake relay has counted afterwards is final.
// It is the "nothing else will happen" signal for the negative assertions; the
// test must not send more events afterwards (they are dropped).
func (e *env) drain(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.p.Close(ctx); err != nil {
		t.Fatalf("draining the push queue: %v", err)
	}
}

// registered returns a mobile client whose device is registered with the relay;
// the fake's request log is left with exactly that one register call.
func (e *env) registered(email string) *testutil.Client {
	c := e.mobile(email)
	if st := setToken(c, pushTokenA); st != 200 && st != 204 {
		e.srv.T.Fatalf("put token: %d", st)
	}
	e.fake.waitOK(1)
	return c
}

func norm(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDeviceRegistrationAndTokenFlow(t *testing.T) {
	// One worker: jobs run in the order they were queued, so a later request
	// arriving at the relay proves that every earlier job has already run.
	e := newEnv(t, func(s *push.Settings) { s.Workers = 1 })
	alice := e.mobile("alice@example.com")

	if st := setToken(alice, pushTokenA); st != 200 && st != 204 {
		t.Fatalf("put token: %d", st)
	}
	reqs := e.fake.waitOK(1)
	dev := e.device(alice)
	if dev.PushUUID == nil || !crypto.IsUUID(*dev.PushUUID) || dev.PushToken == nil || *dev.PushToken != pushTokenA {
		t.Fatalf("device not stored: %+v", dev)
	}
	want := map[string]any{
		"deviceId": *dev.PushUUID, "pushToken": pushTokenA, "userId": alice.UserID,
		"type": model.DeviceAndroid, "identifier": alice.DeviceID, "installationId": testInstallID,
	}
	if reqs[0].Path != "/push/register" || !reflect.DeepEqual(reqs[0].Body, norm(t, want)) {
		t.Fatalf("register request = %+v", reqs[0])
	}
	if reqs[0].Auth != "Bearer access-tok-1" {
		t.Fatalf("auth header = %q", reqs[0].Auth)
	}

	// Same token again: nothing new is sent.
	setToken(alice, pushTokenA)
	// POST is accepted too, with a new token: registers again with the same push id.
	if st := alice.PostJSON("/api/devices/identifier/"+alice.DeviceID+"/token", map[string]any{"pushToken": "fcm-two"}, nil); st/100 != 2 {
		t.Fatalf("post token: %d", st)
	}
	reqs = e.fake.waitOK(2)
	if reqs[1].Body["pushToken"] != "fcm-two" || reqs[1].Body["deviceId"] != *dev.PushUUID {
		t.Fatalf("second register = %+v", reqs[1].Body)
	}
	if n := len(e.fake.ok()); n != 2 {
		t.Fatalf("relay calls = %d, want 2", n)
	}

	// Unauthenticated clear-token (mobile logout) unregisters and clears.
	clearToken := func() int {
		req, _ := http.NewRequest(http.MethodPut, e.srv.URL+"/api/devices/identifier/"+alice.DeviceID+"/clear-token", http.NoBody)
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if st := clearToken(); st/100 != 2 {
		t.Fatalf("clear-token: %d", st)
	}
	reqs = e.fake.waitOK(3)
	if reqs[2].Path != "/push/delete" || !reflect.DeepEqual(reqs[2].Body, norm(t, map[string]any{"id": *dev.PushUUID})) {
		t.Fatalf("delete request = %+v", reqs[2])
	}
	if d := e.device(alice); d.PushToken != nil {
		t.Fatalf("token not cleared: %v", *d.PushToken)
	}
	// A second clear has nothing to unregister.
	clearToken()

	// Empty token via PUT behaves like clear. The registration below is
	// queued after the repeat clear: if that had sent anything, it would be
	// request 4 and the registration request 5.
	setToken(alice, pushTokenA)
	if reqs := e.fake.waitOK(4); len(reqs) != 4 || reqs[3].Path != "/push/register" {
		t.Fatalf("relay calls after repeat clear and re-register = %+v, want exactly 3 earlier calls and the registration", reqs)
	}
	if st := setToken(alice, ""); st/100 != 2 {
		t.Fatalf("empty token: %d", st)
	}
	reqs = e.fake.waitOK(5)
	if reqs[4].Path != "/push/delete" {
		t.Fatalf("empty token did not unregister: %+v", reqs[4])
	}

	if tok, _ := e.fake.counts(); tok != 1 {
		t.Fatalf("token fetched %d times, want 1 (cached)", tok)
	}
	f := e.fake.tokenForms[0]
	if f.Get("grant_type") != "client_credentials" || f.Get("scope") != "api.push" ||
		f.Get("client_id") != "installation."+testInstallID || f.Get("client_secret") != testInstallKey {
		t.Fatalf("token form = %v", f)
	}
}

func TestOnlyMobilePushDevicesRegister(t *testing.T) {
	e := newEnv(t, nil)
	web := e.srv.NewUser("web@example.com") // Chrome extension type 9
	setToken(web, pushTokenA)
	e.drain(t)
	if len(e.fake.ok()) != 0 {
		t.Fatal("non-mobile device registered with the relay")
	}
}

func TestTokenCrossUser(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.registered("alice@example.com")
	bob := e.mobile("bob@example.com")
	// Bob names Alice's device id: the token still goes to Bob's own device.
	bob.PutJSON("/api/devices/identifier/"+alice.DeviceID+"/token", map[string]any{"pushToken": "bobs-token"}, nil)
	if d := e.device(alice); d.PushToken == nil || *d.PushToken != pushTokenA {
		t.Fatalf("alice's token changed: %v", d.PushToken)
	}
	if d := e.device(bob); d.PushToken == nil || *d.PushToken != "bobs-token" {
		t.Fatalf("bob's token = %v", d.PushToken)
	}
	// And unauthenticated requests cannot set one.
	req, _ := http.NewRequest(http.MethodPut, e.srv.URL+"/api/devices/identifier/"+alice.DeviceID+"/token", strings.NewReader(`{"pushToken":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated token put: %d", resp.StatusCode)
	}
}

func TestLoginReregistersExistingDevice(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.registered("alice@example.com")
	alice.MustLogin()
	reqs := e.fake.waitOK(2)
	if reqs[1].Path != "/push/register" || reqs[1].Body["identifier"] != alice.DeviceID {
		t.Fatalf("login did not re-register: %+v", reqs[1])
	}
}

func TestNotifierEvents(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.registered("alice@example.com")
	pushID := *e.device(alice).PushUUID
	rev := time.Date(2026, 1, 2, 3, 4, 5, 678901000, time.UTC)
	const revS = "2026-01-02T03:04:05.678901Z"
	ctx := context.Background()
	n := e.srv.Deps.Notifier
	uid, dev := alice.UserID, alice.DeviceID
	u, err := e.srv.Deps.Store.GetUser(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}

	envelope := func(typ int, deviceID, identifier any, payload map[string]any) map[string]any {
		return map[string]any{"userId": uid, "organizationId": nil, "deviceId": deviceID, "identifier": identifier,
			"type": typ, "payload": payload, "clientType": nil, "installationId": nil}
	}
	tests := []struct {
		name string
		call func()
		want map[string]any
	}{
		{"user update", func() { n.UserUpdate(ctx, app.SyncSettings, uid, rev, dev) },
			envelope(10, pushID, nil, map[string]any{"userId": uid, "date": revS})},
		{"user update no acting device", func() { n.UserUpdate(ctx, app.SyncVault, uid, rev, "") },
			envelope(5, nil, nil, map[string]any{"userId": uid, "date": revS})},
		{"logout", func() { n.Logout(ctx, uid, dev) },
			envelope(11, pushID, dev, map[string]any{"userId": uid, "date": store.FormatTime(u.UpdatedAt), "reason": nil})},
		{"folder", func() { n.FolderUpdate(ctx, app.SyncFolderCreate, "folder-1", uid, rev, dev) },
			envelope(7, pushID, dev, map[string]any{"id": "folder-1", "userId": uid, "revisionDate": revS})},
		{"cipher", func() { n.CipherUpdate(ctx, app.SyncCipherUpdate, "cipher-1", []string{uid}, "", nil, rev, dev) },
			envelope(0, pushID, dev, map[string]any{"id": "cipher-1", "userId": uid, "organizationId": nil,
				"collectionIds": nil, "revisionDate": revS})},
		{"send", func() { n.SendUpdate(ctx, app.SyncSendUpdate, "send-1", uid, rev, dev) },
			envelope(13, pushID, dev, map[string]any{"id": "send-1", "userId": uid, "revisionDate": revS})},
		{"auth request", func() { n.AuthRequest(ctx, uid, "ar-1", dev) },
			envelope(15, pushID, dev, map[string]any{"userId": uid, "id": "ar-1"})},
		{"auth response", func() { n.AuthResponse(ctx, uid, "ar-2", dev) },
			envelope(16, pushID, dev, map[string]any{"userId": uid, "id": "ar-2"})},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.call()
			got := e.fake.waitOK(i + 2) // +1 for the registration
			r := got[i+1]
			if r.Path != "/push/send" || !reflect.DeepEqual(r.Body, norm(t, tc.want)) {
				t.Fatalf("relay got %s %v\nwant %v", r.Path, r.Body, norm(t, tc.want))
			}
		})
	}

	// The websocket-side notifier chain still gets every call.
	if got := len(e.srv.Notifier.Recorded()); got < len(tests) {
		t.Fatalf("previous notifier saw %d calls, want >= %d", got, len(tests))
	}

	// Calls upstream does not push: organization ciphers, several users.
	before := len(e.fake.ok())
	n.CipherUpdate(ctx, app.SyncCipherUpdate, "c", []string{uid}, "org-1", nil, rev, dev)
	n.CipherUpdate(ctx, app.SyncCipherUpdate, "c", []string{uid, "other"}, "", nil, rev, dev)
	e.drain(t)
	if got := len(e.fake.ok()); got != before {
		t.Fatalf("org/multi-user cipher pushed %d requests", got-before)
	}
}

func TestNoPushDeviceNoRelayCall(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.srv.NewUser("alice@example.com") // no push token at all
	n := e.srv.Deps.Notifier
	n.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
	n.Logout(context.Background(), alice.UserID, "")
	n.FolderUpdate(context.Background(), app.SyncFolderCreate, "f", alice.UserID, time.Now(), "")
	e.drain(t)
	if tok, att := e.fake.counts(); tok != 0 || att != 0 {
		t.Fatalf("outbound calls without push devices: tokens=%d relay=%d", tok, att)
	}
}

func TestFolderRequestPushesOverHTTP(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.registered("alice@example.com")
	var f map[string]any
	alice.MustPostJSON("/api/folders", map[string]any{"name": alice.UserKey.EncryptString("work")}, &f)
	reqs := e.fake.waitOK(2)
	if reqs[1].Path != "/push/send" || reqs[1].Body["type"] != float64(7) {
		t.Fatalf("folder create push = %+v", reqs[1])
	}
	pl := reqs[1].Body["payload"].(map[string]any)
	if pl["id"] != f["id"] {
		t.Fatalf("payload id %v, folder %v", pl["id"], f["id"])
	}
	// The encrypted folder name (vault data) is not in the relay payload.
	b, _ := json.Marshal(reqs[1].Body)
	if strings.Contains(string(b), "2.") && strings.Contains(string(b), "|") {
		t.Fatalf("vault data in relay payload: %s", b)
	}
}

func TestAccountDeleteLogsOutAndUnregisters(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.registered("alice@example.com")
	pushID := *e.device(alice).PushUUID
	if st := alice.PostJSON("/api/accounts/delete", map[string]any{"masterPasswordHash": alice.PasswordHash()}, nil); st/100 != 2 {
		t.Fatalf("delete: %d", st)
	}
	var logouts, deletes int
	waitFor(t, func() bool {
		logouts, deletes = 0, 0
		for _, r := range e.fake.ok() {
			switch {
			case r.Path == "/push/send" && r.Body["type"] == float64(11):
				logouts++
				if r.Body["userId"] != alice.UserID {
					t.Fatalf("logout for wrong user: %v", r.Body)
				}
			case r.Path == "/push/delete" && r.Body["id"] == pushID:
				deletes++
			}
		}
		return logouts >= 1 && deletes == 1
	}, "logout and unregister after account deletion")
	if logouts != 1 {
		t.Fatalf("logout pushes = %d, want exactly 1 (not one from the notifier and one forced)", logouts)
	}
}

func TestTokenRefreshAndReuse(t *testing.T) {
	e := newEnv(t, func(*push.Settings) {})
	alice := e.registered("alice@example.com")
	rev := time.Now()
	ctx := context.Background()
	for range 3 {
		e.srv.Deps.Notifier.UserUpdate(ctx, app.SyncVault, alice.UserID, rev, "")
	}
	e.fake.waitOK(4)
	if tok, _ := e.fake.counts(); tok != 1 {
		t.Fatalf("token fetched %d times for 4 calls", tok)
	}

	// Past the cached expiry (fake clock): a new token is fetched.
	e.srv.Clock.Advance(2 * time.Hour)
	e.srv.Deps.Notifier.UserUpdate(ctx, app.SyncVault, alice.UserID, rev, "")
	reqs := e.fake.waitOK(5)
	if tok, _ := e.fake.counts(); tok != 2 || reqs[4].Auth != "Bearer access-tok-2" {
		t.Fatalf("tokens=%d auth=%q", tok, reqs[4].Auth)
	}

	// The relay rejects the cached token: dropped, refetched, request retried once.
	e.fake.mu.Lock()
	base := e.fake.attempts
	e.fake.relayStatus = func(_ int, r *http.Request) int {
		if r.Header.Get("Authorization") == "Bearer access-tok-2" {
			return http.StatusUnauthorized
		}
		return http.StatusOK
	}
	e.fake.mu.Unlock()
	_ = base
	e.srv.Deps.Notifier.UserUpdate(ctx, app.SyncVault, alice.UserID, rev, "")
	reqs = e.fake.waitOK(6)
	if tok, _ := e.fake.counts(); tok != 3 || reqs[5].Auth != "Bearer access-tok-3" {
		t.Fatalf("after 401: tokens=%d auth=%q", tok, reqs[5].Auth)
	}
}

func TestSingleFlightTokenFetch(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.registered("alice@example.com")
	// Force a refetch for a burst of concurrent sends.
	e.srv.Clock.Advance(2 * time.Hour)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
		}()
	}
	wg.Wait()
	e.fake.waitOK(21)
	if tok, _ := e.fake.counts(); tok != 2 {
		t.Fatalf("token fetched %d times, want 2 (initial + one shared refresh)", tok)
	}
}

func TestRetryPolicy(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		wantAttempts int
	}{
		{"5xx is retried up to the limit", 503, 3},
		{"4xx is not retried", 400, 1},
		{"403 is not retried", 403, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nil)
			alice := e.registered("alice@example.com")
			e.fake.mu.Lock()
			e.fake.attempts = 0
			e.fake.relayStatus = func(int, *http.Request) int { return tc.status }
			e.fake.mu.Unlock()
			e.srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
			waitFor(t, func() bool { _, a := e.fake.counts(); return a >= tc.wantAttempts }, "attempts")
			e.drain(t) // retries included: the count is final afterwards
			if _, a := e.fake.counts(); a != tc.wantAttempts {
				t.Fatalf("attempts = %d, want %d", a, tc.wantAttempts)
			}
		})
	}

	t.Run("recovers after a 5xx", func(t *testing.T) {
		e := newEnv(t, nil)
		alice := e.registered("alice@example.com")
		e.fake.mu.Lock()
		e.fake.attempts = 0
		e.fake.relayStatus = func(n int, _ *http.Request) int {
			if n == 1 {
				return 500
			}
			return 200
		}
		e.fake.mu.Unlock()
		e.srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
		e.fake.waitOK(2)
	})
}

func TestRelayDownDoesNotFailRequests(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.mobile("alice@example.com")
	// Both servers gone: connection refused.
	e.fake.relay.Close()
	e.fake.identity.Close()
	start := time.Now()
	if st := setToken(alice, pushTokenA); st/100 != 2 {
		t.Fatalf("token put with relay down: %d", st)
	}
	var f map[string]any
	alice.MustPostJSON("/api/folders", map[string]any{"name": alice.UserKey.EncryptString("x")}, &f)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("requests blocked for %v", d)
	}
	if d := e.device(alice); d.PushToken == nil || *d.PushToken != pushTokenA {
		t.Fatal("token not stored while relay is down")
	}

	// Identity server answering 500s: same.
	e2 := newEnv(t, nil)
	e2.fake.identStatus = 500
	bob := e2.mobile("bob@example.com")
	if st := setToken(bob, pushTokenA); st/100 != 2 {
		t.Fatalf("token put with identity failing: %d", st)
	}
	waitFor(t, func() bool { tok, _ := e2.fake.counts(); return tok >= 3 }, "identity retries")
	if _, att := e2.fake.counts(); att != 0 {
		t.Fatalf("relay called without a token: %d", att)
	}
}

func TestQueueFullDropsWithRateLimitedWarning(t *testing.T) {
	e := newEnv(t, func(s *push.Settings) { s.QueueSize = 2; s.Workers = 1 })
	alice := e.registered("alice@example.com")
	e.fake.mu.Lock()
	e.fake.block = make(chan struct{})
	e.fake.mu.Unlock()
	start := time.Now()
	for range 200 {
		e.srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("notifier blocked for %v with a full queue", d)
	}
	if n := strings.Count(e.logs.String(), "queue full"); n != 1 {
		t.Fatalf("queue-full warnings = %d, want 1 (rate limited)", n)
	}
	e.fake.mu.Lock()
	close(e.fake.block)
	e.fake.block = nil
	e.fake.mu.Unlock()
}

func TestShutdownDrainsQueue(t *testing.T) {
	e := newEnv(t, func(s *push.Settings) { s.Workers = 1 })
	alice := e.registered("alice@example.com")
	e.fake.mu.Lock()
	e.fake.relayStatus = func(int, *http.Request) int { time.Sleep(20 * time.Millisecond); return 200 }
	e.fake.mu.Unlock()
	for range 10 {
		e.srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.p.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(e.fake.ok()); got != 11 {
		t.Fatalf("delivered %d of 11 after Close", got)
	}
	// After Close nothing blocks or panics.
	e.srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
	e.p.UnregisterDevice(context.Background(), "x")
}

func TestShutdownDeadlineAbandons(t *testing.T) {
	e := newEnv(t, func(s *push.Settings) { s.Workers = 1 })
	alice := e.registered("alice@example.com")
	e.fake.mu.Lock()
	e.fake.block = make(chan struct{})
	e.fake.mu.Unlock()
	for range 3 {
		e.srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := e.p.Close(ctx); err == nil {
		t.Fatal("expected a deadline error")
	}
	e.fake.mu.Lock()
	close(e.fake.block)
	e.fake.mu.Unlock()
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hits int
	var mu sync.Mutex
	evil := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
	}))
	defer evil.Close()
	// The relay answers every request with a redirect to another host.
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	e2 := newEnvWithRelay(t, redir.URL)
	alice := e2.mobile("alice@example.com")
	setToken(alice, pushTokenA)
	waitFor(t, func() bool { tok, _ := e2.fake.counts(); return tok >= 1 }, "token fetch")
	e2.drain(t)
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Fatalf("redirect followed, %d hits on the other host", hits)
	}
}

func newEnvWithRelay(t *testing.T, relayURL string) *env {
	t.Helper()
	return newEnv(t, func(s *push.Settings) { s.RelayURI = relayURL })
}

func TestSecretsNeverLogged(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.registered("alice@example.com")
	// Provoke warnings: relay failing hard and a malformed token answer.
	e.fake.mu.Lock()
	e.fake.relayStatus = func(int, *http.Request) int { return 500 }
	e.fake.mu.Unlock()
	e.srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
	waitFor(t, func() bool { return strings.Contains(e.logs.String(), "delivery failed") }, "delivery warning")
	e.fake.mu.Lock()
	e.fake.identStatus = 401
	e.fake.mu.Unlock()
	e.srv.Clock.Advance(2 * time.Hour)
	e.srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
	e.drain(t)
	logs := e.logs.String()
	for _, secret := range []string{testInstallKey, pushTokenA, "access-tok-"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("log contains secret %q:\n%s", secret, logs)
		}
	}
}

func TestDisabledMakesNoOutboundCalls(t *testing.T) {
	f := newFakeRelay(t)
	// Default server wiring: no WARDEND_PUSH_* set, so the module is a no-op.
	srv := testutil.NewServer(t)
	if srv.Deps.Push != nil {
		t.Fatal("push installed without configuration")
	}
	alice := srv.NewClient("alice@example.com")
	alice.DeviceType = model.DeviceAndroid
	alice.MustRegister()
	alice.MustLogin()
	if st := setToken(alice, pushTokenA); st/100 != 2 {
		t.Fatalf("token put: %d", st)
	}
	alice.MustPostJSON("/api/folders", map[string]any{"name": alice.UserKey.EncryptString("x")}, nil)
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/devices/identifier/"+alice.DeviceID+"/clear-token", http.NoBody)
	if resp, err := srv.Client().Do(req); err == nil {
		resp.Body.Close()
	}
	time.Sleep(50 * time.Millisecond)
	if tok, att := f.counts(); tok != 0 || att != 0 {
		t.Fatalf("outbound calls while disabled: %d %d", tok, att)
	}
}

func TestSettingsFromEnv(t *testing.T) {
	keyFile := t.TempDir() + "/key"
	if err := os.WriteFile(keyFile, []byte(testInstallKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := func(m map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	full := map[string]string{"WARDEND_PUSH_INSTALLATION_ID": testInstallID, "WARDEND_PUSH_INSTALLATION_KEY": testInstallKey}
	tests := []struct {
		name    string
		env     map[string]string
		enabled bool
		wantErr string // substring; "" = no error
	}{
		{"nothing set is off", map[string]string{}, false, ""},
		{"id and key enable", full, true, ""},
		{"key from file", map[string]string{"WARDEND_PUSH_INSTALLATION_ID": testInstallID, "WARDEND_PUSH_INSTALLATION_KEY_FILE": keyFile}, true, ""},
		{"explicit false wins", merge(full, "WARDEND_PUSH_ENABLED", "false"), false, ""},
		{"only id", map[string]string{"WARDEND_PUSH_INSTALLATION_ID": testInstallID}, false, "both"},
		{"only key", map[string]string{"WARDEND_PUSH_INSTALLATION_KEY": testInstallKey}, false, "both"},
		{"enabled without credentials", map[string]string{"WARDEND_PUSH_ENABLED": "true"}, true, "UUID"},
		{"enabled with id only", map[string]string{"WARDEND_PUSH_ENABLED": "true", "WARDEND_PUSH_INSTALLATION_ID": testInstallID}, true, "key"},
		{"bad enabled value", merge(full, "WARDEND_PUSH_ENABLED", "yes"), false, "WARDEND_PUSH_ENABLED"},
		{"id not a uuid", merge(base(full), "WARDEND_PUSH_INSTALLATION_ID", "abc"), true, "UUID"},
		{"key and key file", merge(full, "WARDEND_PUSH_INSTALLATION_KEY_FILE", keyFile), false, "not both"},
		{"key with space", merge(full, "WARDEND_PUSH_INSTALLATION_KEY", "a b"), true, "whitespace"},
		{"http relay", merge(full, "WARDEND_PUSH_RELAY_URI", "http://push.bitwarden.com"), true, "https"},
		{"http loopback relay refused from env", merge(full, "WARDEND_PUSH_RELAY_URI", "http://127.0.0.1:9"), true, "https"},
		{"http identity", merge(full, "WARDEND_PUSH_IDENTITY_URI", "http://identity.bitwarden.com"), true, "https"},
		{"relay creds", merge(full, "WARDEND_PUSH_RELAY_URI", "https://user:pw@push.bitwarden.com"), true, "credentials"},
		{"relay query", merge(full, "WARDEND_PUSH_RELAY_URI", "https://push.bitwarden.com/?a=b"), true, "query"},
		{"relay fragment", merge(full, "WARDEND_PUSH_RELAY_URI", "https://push.bitwarden.com/#x"), true, "query or fragment"},
		{"relay no host", merge(full, "WARDEND_PUSH_RELAY_URI", "https:///x"), true, "host"},
		{"relay ftp", merge(full, "WARDEND_PUSH_RELAY_URI", "ftp://push.bitwarden.com"), true, "https"},
		{"relay dotdot", merge(full, "WARDEND_PUSH_RELAY_URI", "https://push.bitwarden.com/a/../b"), true, "path"},
		{"relay escape", merge(full, "WARDEND_PUSH_RELAY_URI", "https://push.bitwarden.com/%2e%2e"), true, "path"},
		{"relay not a url", merge(full, "WARDEND_PUSH_RELAY_URI", "://"), true, "valid URL"},
		{"eu region", merge(merge(full, "WARDEND_PUSH_RELAY_URI", "https://api.bitwarden.eu/"), "WARDEND_PUSH_IDENTITY_URI", "https://identity.bitwarden.eu"), true, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rd := config.NewReader(config.MapLookup(tc.env))
			s := push.SettingsFromEnv(rd)
			err := rd.Err()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if s.Enabled != tc.enabled {
					t.Fatalf("enabled = %v, want %v", s.Enabled, tc.enabled)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), testInstallKey) || strings.Contains(err.Error(), "pw@") {
				t.Fatalf("error leaks a secret: %v", err)
			}
		})
	}

	// Defaults and normalisation.
	rd := config.NewReader(config.MapLookup(full))
	s := push.SettingsFromEnv(rd)
	if s.RelayURI != "https://push.bitwarden.com" || s.IdentityURI != "https://identity.bitwarden.com" {
		t.Fatalf("defaults: %+v", s)
	}
	rd = config.NewReader(config.MapLookup(merge(full, "WARDEND_PUSH_RELAY_URI", "https://api.bitwarden.eu/")))
	if s := push.SettingsFromEnv(rd); s.RelayURI != "https://api.bitwarden.eu" {
		t.Fatalf("trailing slash kept: %q", s.RelayURI)
	}
}

func TestRegisterFailsClosedOnHalfConfig(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"id only":       {"WARDEND_PUSH_INSTALLATION_ID": testInstallID},
		"explicit true": {"WARDEND_PUSH_ENABLED": "true"},
		"http relay":    {"WARDEND_PUSH_INSTALLATION_ID": testInstallID, "WARDEND_PUSH_INSTALLATION_KEY": "k", "WARDEND_PUSH_RELAY_URI": "http://x.example"},
	} {
		t.Run(name, func(t *testing.T) {
			d := &app.Deps{Config: &config.Config{Lookup: config.MapLookup(env)}, Notifier: &app.RecordingNotifier{}}
			if err := push.Register(nil, d); err == nil {
				t.Fatal("expected a startup error")
			}
			if d.Push != nil {
				t.Fatal("push installed despite the error")
			}
		})
	}
	d := &app.Deps{Config: &config.Config{Lookup: config.MapLookup(nil)}, Notifier: &app.RecordingNotifier{}}
	if err := push.Register(nil, d); err != nil || d.Push != nil {
		t.Fatalf("unconfigured: err=%v push=%v", err, d.Push)
	}
}

func TestInstallRejectsLoopbackHTTPWithoutHook(t *testing.T) {
	d := &app.Deps{Notifier: &app.RecordingNotifier{}}
	_, err := push.Install(d, push.Settings{Enabled: true, InstallationID: testInstallID, InstallationKey: "k",
		RelayURI: "http://127.0.0.1:1", IdentityURI: "https://identity.bitwarden.com"})
	if err == nil {
		t.Fatal("http accepted without the test hook")
	}
}

func merge(m map[string]string, k, v string) map[string]string {
	out := map[string]string{}
	for a, b := range m {
		out[a] = b
	}
	out[k] = v
	return out
}

// A message to one user never names another user's device: the identifier is
// a capability (clear-token, login with device).
func TestPushNeverNamesAnotherUsersDevice(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.registered("alice@example.com")
	bob := e.registered("bob@example.com")
	e.fake.waitOK(2)
	ctx := context.Background()
	n := e.srv.Deps.Notifier
	rev := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	uid, dev := bob.UserID, alice.DeviceID
	calls := []func(){
		func() { n.UserUpdate(ctx, app.SyncSettings, uid, rev, dev) },
		func() { n.Logout(ctx, uid, dev) },
		func() { n.FolderUpdate(ctx, app.SyncFolderCreate, "f", uid, rev, dev) },
		func() { n.CipherUpdate(ctx, app.SyncCipherUpdate, "c", []string{uid}, "", nil, rev, dev) },
		func() { n.SendUpdate(ctx, app.SyncSendUpdate, "s", uid, rev, dev) },
		func() { n.AuthRequest(ctx, uid, "ar1", dev) },
		func() { n.AuthResponse(ctx, uid, "ar2", dev) },
	}
	for _, c := range calls {
		c()
	}
	got := e.fake.waitOK(2 + len(calls))
	for _, r := range got[2:] {
		if r.Body["identifier"] != nil || r.Body["deviceId"] != nil {
			t.Fatalf("push to bob names alice's device: %v", r.Body)
		}
	}
}
