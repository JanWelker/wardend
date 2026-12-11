package notify_test

import (
	"context"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/notify"
	"github.com/JanWelker/wardend/internal/testutil"
)

func withEnv(kv map[string]string) func(*config.Config) {
	return func(c *config.Config) { c.Lookup = config.MapLookup(kv) }
}

func wsURL(srv *testutil.Server, path string) string {
	return "ws" + strings.TrimPrefix(srv.URL, "http") + path
}

func hubOf(t *testing.T, srv *testutil.Server) *notify.Hub {
	t.Helper()
	h, ok := srv.Deps.Notifier.(*notify.Hub)
	if !ok {
		t.Fatalf("d.Notifier is %T, want *notify.Hub", srv.Deps.Notifier)
	}
	t.Cleanup(h.Close)
	return h
}

func login(t *testing.T, srv *testutil.Server, email string) *testutil.Client {
	t.Helper()
	c := srv.NewUser(email)
	c.MustLogin()
	return c
}

// dial opens the hub and performs the SignalR handshake.
func dial(t *testing.T, srv *testutil.Server, token string) *websocket.Conn {
	t.Helper()
	ws, _, err := dialRaw(srv, "/notifications/hub?access_token="+token, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	handshake(t, ws)
	return ws
}

// dialRaw dials path and returns the connection, the HTTP status of the
// handshake answer (0 if there was none) and the dial error.
func dialRaw(srv *testutil.Server, path string, h http.Header) (conn *websocket.Conn, status int, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(ctx, wsURL(srv, path), &websocket.DialOptions{HTTPHeader: h})
	if resp != nil {
		status = resp.StatusCode
		if err != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	return conn, status, err
}

func handshake(t *testing.T, ws *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ws.Write(ctx, websocket.MessageText, []byte(`{"protocol":"messagepack","version":1}`+"\x1e")); err != nil {
		t.Fatal(err)
	}
	typ, b, err := ws.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || string(b) != "{}\x1e" {
		t.Fatalf("handshake reply: typ=%v %q err=%v", typ, b, err)
	}
}

// recv reads one frame and decodes it as a SignalR invocation.
func recv(t *testing.T, ws *websocket.Conn, wait time.Duration) []any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	_, b, err := ws.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return decodeFrame(t, b)
}

func decodeFrame(t *testing.T, b []byte) []any {
	t.Helper()
	p, rest, err := notify.SplitFrame(b, 1<<20)
	if err != nil || len(rest) != 0 {
		t.Fatalf("frame: %v rest=%d", err, len(rest))
	}
	v, _, err := notify.MPDecode(p)
	if err != nil {
		t.Fatalf("msgpack: %v", err)
	}
	return v.([]any)
}

// expectFirstID asserts the next frame concerns object id. A read that
// times out closes the connection (coder/websocket), so "nothing arrived" is
// shown by the first frame being the sentinel sent afterwards.
func expectFirstID(t *testing.T, ws *websocket.Conn, id string) {
	t.Helper()
	pl := argOf(recv(t, ws, 3*time.Second))["Payload"].(map[string]any)
	if pl["Id"] != id {
		t.Fatalf("got frame for %v, want %v (an earlier event leaked)", pl["Id"], id)
	}
}

func argOf(msg []any) map[string]any { return msg[4].([]any)[0].(map[string]any) }

func TestHubDeliversFrames(t *testing.T) {
	srv := testutil.NewServer(t)
	hub := hubOf(t, srv)
	alice := login(t, srv, "alice@example.com")
	ws := dial(t, srv, alice.AccessToken)
	defer ws.CloseNow()

	rev := time.Date(2026, 6, 1, 12, 30, 0, 0, time.UTC)
	srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, alice.UserID, rev, alice.DeviceID)
	msg := recv(t, ws, 3*time.Second)
	if msg[0] != int64(1) || msg[3] != "ReceiveMessage" || len(msg[1].(map[string]any)) != 0 || msg[2] != nil {
		t.Fatalf("envelope: %v", msg)
	}
	arg := argOf(msg)
	if arg["Type"] != int64(5) || arg["ContextId"] != nil {
		t.Fatalf("arg: %v", arg)
	}
	pl := arg["Payload"].(map[string]any)
	if pl["UserId"] != alice.UserID || !pl["Date"].(time.Time).Equal(rev) {
		t.Fatalf("payload: %v", pl)
	}

	// Folder update carries the acting device as ContextId.
	srv.Deps.Notifier.FolderUpdate(context.Background(), app.SyncFolderCreate, "f1", alice.UserID, rev, alice.DeviceID)
	arg = argOf(recv(t, ws, 3*time.Second))
	pl = arg["Payload"].(map[string]any)
	if arg["ContextId"] != alice.DeviceID || arg["Type"] != int64(7) || pl["Id"] != "f1" || pl["UserId"] != alice.UserID {
		t.Fatalf("folder: %v", arg)
	}

	// Personal cipher: UserId set, no org.
	srv.Deps.Notifier.CipherUpdate(context.Background(), app.SyncCipherUpdate, "c1", []string{alice.UserID}, "", nil, rev, alice.DeviceID)
	pl = argOf(recv(t, ws, 3*time.Second))["Payload"].(map[string]any)
	if pl["Id"] != "c1" || pl["UserId"] != alice.UserID || pl["OrganizationId"] != nil || pl["CollectionIds"] != nil ||
		!pl["RevisionDate"].(time.Time).Equal(rev) {
		t.Fatalf("cipher: %v", pl)
	}
	// Org cipher with collections: UserId null, collection ids, revision = now.
	srv.Deps.Notifier.CipherUpdate(context.Background(), app.SyncCipherCreate, "c2", []string{alice.UserID}, "org1", []string{"col1", "col2"}, rev, alice.DeviceID)
	pl = argOf(recv(t, ws, 3*time.Second))["Payload"].(map[string]any)
	cols := pl["CollectionIds"].([]any)
	if pl["UserId"] != nil || pl["OrganizationId"] != "org1" || len(cols) != 2 || cols[1] != "col2" {
		t.Fatalf("org cipher: %v", pl)
	}

	srv.Deps.Notifier.SendUpdate(context.Background(), app.SyncSendCreate, "s1", alice.UserID, rev, alice.DeviceID)
	arg = argOf(recv(t, ws, 3*time.Second))
	if arg["Type"] != int64(12) || arg["ContextId"] != nil || arg["Payload"].(map[string]any)["Id"] != "s1" {
		t.Fatalf("send: %v", arg)
	}

	srv.Deps.Notifier.AuthRequest(context.Background(), alice.UserID, "ar1", alice.DeviceID)
	arg = argOf(recv(t, ws, 3*time.Second))
	if arg["Type"] != int64(15) || arg["ContextId"] != alice.DeviceID || arg["Payload"].(map[string]any)["Id"] != "ar1" {
		t.Fatalf("auth request: %v", arg)
	}

	// The replaced notifier still records everything.
	if len(srv.Notifier.Recorded()) != 6 {
		t.Errorf("recorded %d notifications, want 6", len(srv.Notifier.Recorded()))
	}
	_ = hub
}

func TestHubIsolatesUsers(t *testing.T) {
	srv := testutil.NewServer(t)
	hubOf(t, srv)
	alice := login(t, srv, "alice@example.com")
	bob := login(t, srv, "bob@example.com")
	wa, wb := dial(t, srv, alice.AccessToken), dial(t, srv, bob.AccessToken)
	defer wa.CloseNow()
	defer wb.CloseNow()

	n := srv.Deps.Notifier
	n.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
	n.CipherUpdate(context.Background(), app.SyncCipherUpdate, "c", []string{alice.UserID}, "", nil, time.Now(), "")
	n.AuthRequest(context.Background(), alice.UserID, "x", "")
	n.AuthResponse(context.Background(), alice.UserID, "x", "")
	recv(t, wa, 3*time.Second)

	// Fan-out to several users reaches exactly the listed ones; bob's first
	// frame is the one addressed to him.
	n.CipherUpdate(context.Background(), app.SyncCipherUpdate, "c-bob", []string{bob.UserID}, "org", []string{"col"}, time.Now(), "")
	expectFirstID(t, wb, "c-bob")
	n.CipherUpdate(context.Background(), app.SyncCipherUpdate, "c-both", []string{alice.UserID, bob.UserID}, "org", []string{"col"}, time.Now(), "")
	expectFirstID(t, wb, "c-both")
}

func TestHubRejectsBadTokens(t *testing.T) {
	srv := testutil.NewServer(t)
	hubOf(t, srv)
	alice := login(t, srv, "alice@example.com")
	good := alice.AccessToken

	check := func(name, path string, hdr http.Header, wantStatus int) {
		t.Helper()
		_, status, err := dialRaw(srv, path, hdr)
		if err == nil {
			t.Errorf("%s: connected", name)
			return
		}
		if status != wantStatus {
			t.Errorf("%s: status %d err %v, want %d", name, status, err, wantStatus)
		}
	}
	check("no token", "/notifications/hub", nil, 401)
	check("garbage", "/notifications/hub?access_token=abc.def.ghi", nil, 401)
	check("truncated", "/notifications/hub?access_token="+good[:len(good)-5], nil, 401)

	// The Authorization header works too.
	ws, _, err := dialRaw(srv, "/notifications/hub", http.Header{"Authorization": {"Bearer " + good}})
	if err != nil {
		t.Fatalf("header auth: %v", err)
	}
	ws.CloseNow()

	// Foreign origin is refused, the own origin is fine.
	check("evil origin", "/notifications/hub?access_token="+good, http.Header{"Origin": {"https://evil.example"}}, 403)
	ws, _, err = dialRaw(srv, "/notifications/hub?access_token="+good, http.Header{"Origin": {srv.Config.DomainOrigin}})
	if err != nil {
		t.Fatalf("own origin: %v", err)
	}
	ws.CloseNow()

	// A rotated security stamp voids the token.
	u, err := srv.Deps.Store.GetUser(context.Background(), alice.UserID)
	if err != nil {
		t.Fatal(err)
	}
	u.SecurityStamp = crypto.NewUUID()
	if err := srv.Deps.Store.UpdateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	check("rotated stamp", "/notifications/hub?access_token="+good, nil, 401)

	// So does expiry.
	bob := login(t, srv, "bob@example.com")
	srv.Clock.Advance(24 * time.Hour)
	check("expired", "/notifications/hub?access_token="+bob.AccessToken, nil, 401)
}

func TestHubBadHandshakeAndMessagesClosed(t *testing.T) {
	srv := testutil.NewServer(t)
	hubOf(t, srv)
	alice := login(t, srv, "alice@example.com")

	for name, msg := range map[string]struct {
		typ websocket.MessageType
		b   []byte
	}{
		"json protocol": {websocket.MessageText, []byte(`{"protocol":"json","version":1}` + "\x1e")},
		"binary first":  {websocket.MessageBinary, []byte{1}},
	} {
		ws, _, err := dialRaw(srv, "/notifications/hub?access_token="+alice.AccessToken, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ws.Write(ctx, msg.typ, msg.b)
		if _, _, err := ws.Read(ctx); err == nil {
			t.Errorf("%s: connection stayed open", name)
		}
		cancel()
	}

	// After the handshake, garbage and oversized messages end the connection.
	for name, b := range map[string][]byte{"garbage": {0xff, 0xff}, "oversize": make([]byte, 10000)} {
		ws := dial(t, srv, alice.AccessToken)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ws.Write(ctx, websocket.MessageBinary, b)
		if _, _, err := ws.Read(ctx); err == nil {
			t.Errorf("%s: connection stayed open", name)
		}
		cancel()
	}
	// A valid client ping is accepted.
	ws := dial(t, srv, alice.AccessToken)
	defer ws.CloseNow()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := ws.Write(ctx, websocket.MessageBinary, []byte{0x02, 0x91, 0x06}); err != nil {
		t.Fatal(err)
	}
	srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
	recv(t, ws, 3*time.Second)
}

func TestHubLogoutPushesAndCloses(t *testing.T) {
	srv := testutil.NewServer(t)
	hub := hubOf(t, srv)
	alice := login(t, srv, "alice@example.com")
	ws := dial(t, srv, alice.AccessToken)
	defer ws.CloseNow()
	srv.Deps.Notifier.Logout(context.Background(), alice.UserID, alice.DeviceID)
	arg := argOf(recv(t, ws, 3*time.Second))
	if arg["Type"] != int64(11) || arg["ContextId"] != alice.DeviceID {
		t.Fatalf("logout: %v", arg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, _, err := ws.Read(ctx); err == nil {
		t.Fatal("connection still open after logout")
	}
	waitFor(t, func() bool { return hub.Conns() == 0 })
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func TestHubDropsSlowConsumer(t *testing.T) {
	srv := testutil.NewServer(t, withEnv(map[string]string{"WARDEND_WS_SEND_QUEUE": "2"}))
	hub := hubOf(t, srv)
	alice := login(t, srv, "alice@example.com")
	slow := dial(t, srv, alice.AccessToken) // never reads again
	defer slow.CloseNow()
	fast := dial(t, srv, alice.AccessToken)
	defer fast.CloseNow()
	fast.SetReadLimit(1 << 20)
	frames := make(chan []byte, 1<<16)
	go func() { // the fast client keeps draining so it is never the one dropped
		for {
			_, b, err := fast.Read(context.Background())
			if err != nil {
				close(frames)
				return
			}
			frames <- b
		}
	}()
	if hub.Conns() != 2 {
		t.Fatalf("conns %d", hub.Conns())
	}
	// Big frames fill the socket buffers of the unread connection; its
	// two-slot queue then overflows and the hub drops it without blocking.
	cols := make([]string, 2000)
	for i := range cols {
		cols[i] = crypto.NewUUID()
	}
	// Lock-step with the fast client: the next frame is sent only after the
	// fast client received the previous one, so its queue never holds more
	// than one frame and only the unread connection can overflow, however
	// loaded the machine is.
	deadline := time.After(60 * time.Second)
	for i := 0; i < 3000 && hub.Conns() > 1; i++ {
		start := time.Now()
		srv.Deps.Notifier.CipherUpdate(context.Background(), app.SyncCipherUpdate, "c", []string{alice.UserID}, "o", cols, time.Now(), "")
		if time.Since(start) > 5*time.Second {
			t.Fatal("notifier blocked on a slow consumer")
		}
		select {
		case _, ok := <-frames:
			if !ok {
				t.Fatal("fast connection was closed")
			}
		case <-deadline:
			t.Fatal("fast client stopped receiving")
		}
	}
	waitFor(t, func() bool { return hub.Conns() == 1 })
	srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
	timeout := time.After(10 * time.Second)
	for { // the fast client still works
		select {
		case b, ok := <-frames:
			if !ok {
				t.Fatal("fast connection was closed")
			}
			if argOf(decodeFrame(t, b))["Type"] == int64(5) {
				return
			}
		case <-timeout:
			t.Fatal("fast client got no update")
		}
	}
}

func TestHubConnectionLimits(t *testing.T) {
	srv := testutil.NewServer(t, withEnv(map[string]string{
		"WARDEND_WS_MAX_CONNECTIONS_PER_USER": "2", "WARDEND_WS_MAX_CONNECTIONS": "3", "WARDEND_WS_MAX_ANONYMOUS_PER_IP": "1"}))
	hub := hubOf(t, srv)
	alice := login(t, srv, "alice@example.com")
	bob := login(t, srv, "bob@example.com")

	w1, w2 := dial(t, srv, alice.AccessToken), dial(t, srv, alice.AccessToken)
	defer w1.CloseNow()
	defer w2.CloseNow()
	// Third connection of the same user evicts the oldest.
	w3 := dial(t, srv, alice.AccessToken)
	defer w3.CloseNow()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, _, err := w1.Read(ctx); err == nil {
		t.Fatal("oldest connection not evicted")
	}
	waitFor(t, func() bool { return hub.Conns() == 2 })
	srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, alice.UserID, time.Now(), "")
	recv(t, w2, 3*time.Second)
	recv(t, w3, 3*time.Second)

	// Global limit (3): bob fits once, then the hub is full.
	wb := dial(t, srv, bob.AccessToken)
	defer wb.CloseNow()
	ws, _, err := dialRaw(srv, "/notifications/hub?access_token="+bob.AccessToken, nil)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		// Accepted upgrade, then closed with "try again later".
		if _, _, err := ws.Read(ctx); err == nil {
			t.Fatal("connection over the global limit stayed open")
		}
	}
	waitFor(t, func() bool { return hub.Conns() == 3 })
}

func TestAnonymousHub(t *testing.T) {
	srv := testutil.NewServer(t, withEnv(map[string]string{"WARDEND_WS_MAX_ANONYMOUS_PER_IP": "2"}))
	hub := hubOf(t, srv)
	owner := srv.NewUser("owner@example.com")
	id := pendingAuthRequest(t, srv, owner.UserID)

	// Not a UUID: refused.
	if _, status, err := dialRaw(srv, "/notifications/anonymous-hub?Token=../../x", nil); err == nil || status != http.StatusBadRequest {
		t.Fatalf("bad token: %v %v", status, err)
	}
	dialAnon := func(token string) *websocket.Conn {
		ws, _, err := dialRaw(srv, "/notifications/anonymous-hub?Token="+token, nil)
		if err != nil {
			t.Fatal(err)
		}
		handshake(t, ws)
		return ws
	}
	otherID := pendingAuthRequest(t, srv, owner.UserID)
	a, other := dialAnon(id), dialAnon(otherID)
	defer a.CloseNow()
	defer other.CloseNow()

	srv.Deps.Notifier.AuthResponse(context.Background(), "user-1", id, "dev-9")
	msg := recv(t, a, 3*time.Second)
	if msg[3] != "AuthRequestResponseRecieved" {
		t.Fatalf("target: %v", msg[3])
	}
	arg := argOf(msg)
	pl := arg["Payload"].(map[string]any)
	if arg["Type"] != int64(16) || arg["UserId"] != "user-1" || pl["Id"] != id || pl["UserId"] != "user-1" {
		t.Fatalf("anonymous arg: %v", arg)
	}
	// The other subscription only ever sees its own request.
	srv.Deps.Notifier.AuthResponse(context.Background(), "user-2", otherID, "")
	expectFirstID(t, other, otherID)

	// Per-IP limit (2).
	ws, _, err := dialRaw(srv, "/notifications/anonymous-hub?Token="+pendingAuthRequest(t, srv, owner.UserID), nil)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, _, err := ws.Read(ctx); err == nil {
			t.Fatal("third anonymous connection per IP stayed open")
		}
	}
	a.CloseNow()
	other.CloseNow()
	waitFor(t, func() bool { return hub.Conns() == 0 })
}

// pendingAuthRequest stores a fresh auth request of userID and returns its id.
func pendingAuthRequest(t *testing.T, srv *testutil.Server, userID string) string {
	t.Helper()
	id := crypto.NewUUID()
	err := srv.Deps.Store.CreateAuthRequest(t.Context(), &model.AuthRequest{
		ID: id, UserID: userID, RequestDeviceIdentifier: crypto.NewUUID(), RequestIP: "127.0.0.1",
		AccessCodeHash: "x", PublicKey: "k", CreationDate: srv.Clock.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// L7: the anonymous hub only accepts ids of pending, unexpired auth
// requests, and anonymous connections have their own cap below the total.
func TestAnonymousHubRequiresPendingRequest(t *testing.T) {
	srv := testutil.NewServer(t, withEnv(map[string]string{
		"WARDEND_WS_MAX_CONNECTIONS": "20", "WARDEND_WS_MAX_ANONYMOUS": "1",
	}))
	hub := hubOf(t, srv)
	owner := srv.NewUser("owner@example.com")
	if _, st, err := dialRaw(srv, "/notifications/anonymous-hub?Token="+crypto.NewUUID(), nil); err == nil || st != http.StatusBadRequest {
		t.Fatalf("unknown auth request id: %d %v", st, err)
	}
	old := pendingAuthRequest(t, srv, owner.UserID)
	srv.Clock.Advance(16 * time.Minute)
	if _, st, err := dialRaw(srv, "/notifications/anonymous-hub?Token="+old, nil); err == nil || st != http.StatusBadRequest {
		t.Fatalf("expired auth request id: %d %v", st, err)
	}
	first, _, err := dialRaw(srv, "/notifications/anonymous-hub?Token="+pendingAuthRequest(t, srv, owner.UserID), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer first.CloseNow()
	handshake(t, first)
	// The anonymous share (1) is full although the total (20) is not.
	ws, _, err := dialRaw(srv, "/notifications/anonymous-hub?Token="+pendingAuthRequest(t, srv, owner.UserID), nil)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, _, err := ws.Read(ctx); err == nil {
			t.Fatal("anonymous connection beyond WARDEND_WS_MAX_ANONYMOUS stayed open")
		}
	}
	// Authenticated users still get in.
	alice := login(t, srv, "alice@example.com")
	aws := dial(t, srv, alice.AccessToken)
	defer aws.CloseNow()
	first.CloseNow()
	aws.CloseNow()
	waitFor(t, func() bool { return hub.Conns() == 0 })
}

func TestNegotiate(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := login(t, srv, "alice@example.com")
	var out map[string]any
	if st := alice.PostJSON("/notifications/hub/negotiate?negotiateVersion=1", nil, &out); st != 200 {
		t.Fatalf("status %d", st)
	}
	if out["connectionId"] == "" || out["negotiateVersion"] != float64(1) || out["availableTransports"] == nil {
		t.Fatalf("negotiate: %v", out)
	}
	resp, err := http.Post(srv.URL+"/notifications/hub/negotiate", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated negotiate: %d", resp.StatusCode)
	}
}

// Connections, their goroutines and registry entries are gone after the
// clients leave or the hub closes.
func TestNoGoroutineLeak(t *testing.T) {
	srv := testutil.NewServer(t)
	hub := hubOf(t, srv)
	alice := login(t, srv, "alice@example.com")
	// Warm up pools and keep-alive goroutines.
	w := dial(t, srv, alice.AccessToken)
	w.Close(websocket.StatusNormalClosure, "")
	waitFor(t, func() bool { return hub.Conns() == 0 })
	time.Sleep(100 * time.Millisecond)
	base := runtime.NumGoroutine()

	var conns []*websocket.Conn
	for i := 0; i < 5; i++ {
		conns = append(conns, dial(t, srv, alice.AccessToken))
	}
	for _, c := range conns[:3] {
		c.Close(websocket.StatusNormalClosure, "") // clean close
	}
	waitFor(t, func() bool { return hub.Conns() == 2 })
	hub.Close() // shutdown with two open connections
	if hub.Conns() != 0 {
		t.Fatalf("conns after Close: %d", hub.Conns())
	}
	for _, c := range conns[3:] {
		c.CloseNow()
	}
	waitFor(t, func() bool { return runtime.NumGoroutine() <= base+2 })
}

// A connection whose session was revoked without a Logout push is closed by
// the periodic re-check.
func TestHubRevalidatesStamp(t *testing.T) {
	srv := testutil.NewServer(t, withEnv(map[string]string{"WARDEND_WS_REVALIDATE_INTERVAL": "1s"}))
	hub := hubOf(t, srv)
	alice := login(t, srv, "alice@example.com")
	bob := login(t, srv, "bob@example.com")
	wa, wb := dial(t, srv, alice.AccessToken), dial(t, srv, bob.AccessToken)
	defer wa.CloseNow()
	defer wb.CloseNow()
	u, err := srv.Deps.Store.GetUser(context.Background(), alice.UserID)
	if err != nil {
		t.Fatal(err)
	}
	u.SecurityStamp = crypto.NewUUID()
	if err := srv.Deps.Store.UpdateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, _, err := wa.Read(ctx); err == nil {
		t.Fatal("connection with a rotated stamp stayed open")
	}
	waitFor(t, func() bool { return hub.Conns() == 1 })
	srv.Deps.Notifier.UserUpdate(context.Background(), app.SyncVault, bob.UserID, time.Now(), "")
	recv(t, wb, 3*time.Second) // bob is unaffected
}
