package notify

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/JanWelker/wardend/internal/app"
)

// HubOptions bound what the hub keeps in memory and how long it waits.
type HubOptions struct {
	MaxConns        int           // all connections (authenticated + anonymous)
	MaxPerUser      int           // authenticated connections per user; the oldest is evicted
	MaxAnonPerIP    int           // anonymous connections per client IP
	MaxAnon         int           // all anonymous connections; 0 means MaxConns/10 (at least 1)
	SendQueue       int           // frames queued per connection before it is dropped
	PingInterval    time.Duration // SignalR ping to the client
	ClientTimeout   time.Duration // close when nothing was received for this long
	WriteTimeout    time.Duration // a single write must finish within this
	HandshakeWait   time.Duration // time allowed to send the SignalR handshake
	Revalidate      time.Duration // re-check the user's stamp/state of open connections
	AnonMaxLifetime time.Duration // anonymous connections live at most this long
}

// DefaultHubOptions are the production values.
func DefaultHubOptions() HubOptions {
	return HubOptions{
		MaxConns: 10000, MaxPerUser: 20, MaxAnonPerIP: 25, SendQueue: 64,
		PingInterval: 15 * time.Second, ClientTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second,
		HandshakeWait: 10 * time.Second, Revalidate: 2 * time.Minute, AnonMaxLifetime: 20 * time.Minute,
	}
}

// Hub is the websocket hub and implements app.Notifier. Notifier methods
// never block: they only queue frames, a slow consumer is dropped.
type Hub struct {
	log   *slog.Logger
	opt   HubOptions
	next  app.Notifier // the notifier that was replaced; still told about everything
	clock func() time.Time
	// owners resolves the users that own a device identifier. ContextId (the
	// acting device) goes only to the owners of that device: the identifier
	// is a capability (login-with-device requests, push token clearing), so
	// other recipients of an organization-wide change get null. Without a
	// resolver no frame carries one.
	owners func(ctx context.Context, deviceID string) []string

	mu        sync.Mutex
	closed    bool
	total     int
	users     map[string][]*conn        // user id -> connections, oldest first
	anon      map[string]map[*conn]bool // auth request id -> connections
	perIP     map[string]int            // anonymous connections per client IP key
	anonTotal int                       // anonymous connections
	wg        sync.WaitGroup
	ctx       context.Context
	cancel    context.CancelFunc
}

// NewHub returns a hub. next may be nil.
func NewHub(log *slog.Logger, opt HubOptions, next app.Notifier, now func() time.Time) *Hub {
	if now == nil {
		now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Hub{log: log, opt: opt, next: next, clock: now, ctx: ctx, cancel: cancel,
		users: map[string][]*conn{}, anon: map[string]map[*conn]bool{}, perIP: map[string]int{}}
}

var _ app.Notifier = (*Hub)(nil)

// SetDeviceOwners installs the device owner lookup; call before serving.
func (h *Hub) SetDeviceOwners(f func(ctx context.Context, deviceID string) []string) { h.owners = f }

// contextFor returns, for an acting device, a function giving the ContextId a
// recipient may see: the device identifier for its owner, "" for anyone else.
// Clients only use ContextId to skip their own change, and treat null as "not
// mine", so withholding it never breaks a client.
func (h *Hub) contextFor(ctx context.Context, acting string) func(userID string) string {
	if acting == "" || h.owners == nil {
		return func(string) string { return "" }
	}
	owned := map[string]bool{}
	for _, u := range h.owners(ctx, acting) {
		owned[u] = true
	}
	return func(userID string) string {
		if owned[userID] {
			return acting
		}
		return ""
	}
}

// conn is one websocket connection.
type conn struct {
	user, device, stamp string // authenticated connections
	reqID, ipKey        string // anonymous connections
	created             time.Time

	send chan []byte // nil entry = close gracefully after the queued frames
	ctx  context.Context
	stop context.CancelFunc
	ws   *websocket.Conn
	once sync.Once
}

func newConn(parent context.Context, ws *websocket.Conn, queue int, now time.Time) *conn {
	ctx, stop := context.WithCancel(parent)
	return &conn{ws: ws, ctx: ctx, stop: stop, send: make(chan []byte, queue), created: now}
}

// kill ends the connection immediately.
func (c *conn) kill() {
	c.once.Do(func() {
		c.stop()
		_ = c.ws.CloseNow() // already tearing down; nothing to do on failure
	})
}

// enqueue queues a frame; a full queue means the client stopped reading, so
// the connection is dropped instead of making the caller wait.
func (c *conn) enqueue(frame []byte) bool {
	select {
	case c.send <- frame:
		return true
	default:
		c.kill()
		return false
	}
}

var (
	errHubClosed = errors.New("notify: hub closed")
	errTooMany   = errors.New("notify: too many connections")
)

// addUser registers an authenticated connection, evicting the user's oldest
// one when the per-user limit is reached.
func (h *Hub) addUser(c *conn) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return errHubClosed
	}
	if h.total >= h.opt.MaxConns {
		return errTooMany
	}
	list := h.users[c.user]
	if len(list) >= h.opt.MaxPerUser {
		go list[0].kill() // not under the lock: kill does I/O
		list = list[1:]
		h.total--
	}
	h.users[c.user] = append(list, c)
	h.total++
	h.wg.Add(1)
	return nil
}

func (h *Hub) removeUser(c *conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	list := h.users[c.user]
	for i, x := range list {
		if x == c {
			list = append(list[:i:i], list[i+1:]...)
			h.total--
			break
		}
	}
	if len(list) == 0 {
		delete(h.users, c.user)
	} else {
		h.users[c.user] = list
	}
	h.wg.Done()
}

func (h *Hub) maxAnon() int {
	if h.opt.MaxAnon > 0 {
		return h.opt.MaxAnon
	}
	return max(1, h.opt.MaxConns/10)
}

// addAnon registers an anonymous connection for an auth request id.
func (h *Hub) addAnon(c *conn) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return errHubClosed
	}
	// Anonymous connections get their own share of the total, so
	// unauthenticated clients cannot take every slot from logged-in users.
	if h.total >= h.opt.MaxConns || h.anonTotal >= h.maxAnon() || h.perIP[c.ipKey] >= h.opt.MaxAnonPerIP {
		return errTooMany
	}
	if h.anon[c.reqID] == nil {
		h.anon[c.reqID] = map[*conn]bool{}
	}
	h.anon[c.reqID][c] = true
	h.perIP[c.ipKey]++
	h.anonTotal++
	h.total++
	h.wg.Add(1)
	return nil
}

func (h *Hub) removeAnon(c *conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if m := h.anon[c.reqID]; m[c] {
		delete(m, c)
		if len(m) == 0 {
			delete(h.anon, c.reqID)
		}
		h.perIP[c.ipKey]--
		h.anonTotal--
		if h.perIP[c.ipKey] <= 0 {
			delete(h.perIP, c.ipKey)
		}
		h.total--
	}
	h.wg.Done()
}

// Conns returns the number of open connections (authenticated + anonymous).
func (h *Hub) Conns() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.total
}

// DeviceConnected reports whether the user's device currently holds an
// authenticated hub connection, i.e. it is logged in and online right now.
func (h *Hub) DeviceConnected(userID, deviceID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.users[userID] {
		if c.device == deviceID {
			return true
		}
	}
	return false
}

// Close drops every connection, refuses new ones and waits for the
// connection goroutines to finish.
func (h *Hub) Close() {
	h.mu.Lock()
	h.closed = true
	var all []*conn
	for _, l := range h.users {
		all = append(all, l...)
	}
	for _, m := range h.anon {
		for c := range m {
			all = append(all, c)
		}
	}
	h.mu.Unlock()
	h.cancel()
	for _, c := range all {
		c.kill()
	}
	h.wg.Wait()
}

// ---- delivery ----

func (h *Hub) sendUser(userID string, frame []byte, closeAfter bool) {
	h.mu.Lock()
	list := append([]*conn(nil), h.users[userID]...)
	h.mu.Unlock()
	for _, c := range list {
		if !c.enqueue(frame) {
			h.log.Warn("dropping websocket connection that stopped reading")
			continue
		}
		if closeAfter {
			c.enqueue(nil)
		}
	}
}

func (h *Hub) sendAnon(reqID string, frame []byte) {
	h.mu.Lock()
	var list []*conn
	for c := range h.anon[reqID] {
		list = append(list, c)
	}
	h.mu.Unlock()
	for _, c := range list {
		c.enqueue(frame)
	}
}

// KickUser closes every connection of the user (without a message).
func (h *Hub) KickUser(userID string) {
	h.mu.Lock()
	list := append([]*conn(nil), h.users[userID]...)
	h.mu.Unlock()
	for _, c := range list {
		c.kill()
	}
}

// ---- app.Notifier ----

// The frames follow vaultwarden's notifications.rs: ContextId is the acting
// device where upstream sets it (clients ignore their own changes by it).

func (h *Hub) UserUpdate(ctx context.Context, t app.UpdateType, userID string, revision time.Time, acting string) {
	if h.next != nil {
		h.next.UserUpdate(ctx, t, userID, revision, acting)
	}
	h.sendUser(userID, invocation("", t, userDatePayload(userID, revision)), false)
}

// Logout pushes LogOut and then closes the user's connections: the security
// stamp changed, so their tokens are void anyway and clients reconnect with
// fresh ones.
func (h *Hub) Logout(ctx context.Context, userID, acting string) {
	if h.next != nil {
		h.next.Logout(ctx, userID, acting)
	}
	h.sendUser(userID, invocation(h.contextFor(ctx, acting)(userID), app.LogOut, userDatePayload(userID, h.clock())), true)
}

func (h *Hub) FolderUpdate(ctx context.Context, t app.UpdateType, folderID, userID string, revision time.Time, acting string) {
	if h.next != nil {
		h.next.FolderUpdate(ctx, t, folderID, userID, revision, acting)
	}
	h.sendUser(userID, invocation(h.contextFor(ctx, acting)(userID), t, idUserDatePayload(folderID, userID, revision)), false)
}

func (h *Hub) CipherUpdate(ctx context.Context, t app.UpdateType, cipherID string, userIDs []string, orgID string, collectionIDs []string, revision time.Time, acting string) {
	if h.next != nil {
		h.next.CipherUpdate(ctx, t, cipherID, userIDs, orgID, collectionIDs, revision, acting)
	}
	// Personal cipher: UserId is the owner. Organization cipher: UserId is
	// null; with collections, the revision is "now" or clients would not
	// sync a collection change.
	personal := ""
	if orgID == "" && len(userIDs) == 1 {
		personal = userIDs[0]
	}
	if len(collectionIDs) > 0 {
		personal, revision = "", h.clock()
	}
	build := func(contextID string) []byte {
		return invocation(contextID, t, func(e *mpEncoder) {
			e.MapHeader(5).KeyStr("Id", cipherID)
			if personal == "" {
				e.KeyNil("UserId")
			} else {
				e.KeyStr("UserId", personal)
			}
			if orgID == "" {
				e.KeyNil("OrganizationId")
			} else {
				e.KeyStr("OrganizationId", orgID)
			}
			if len(collectionIDs) == 0 {
				e.KeyNil("CollectionIds")
			} else {
				e.Str("CollectionIds").ArrayHeader(len(collectionIDs))
				for _, id := range collectionIDs {
					e.Str(id)
				}
			}
			e.KeyTime("RevisionDate", revision)
		})
	}
	own := h.contextFor(ctx, acting)
	frames := map[string][]byte{}
	for _, u := range userIDs {
		c := own(u)
		if frames[c] == nil {
			frames[c] = build(c)
		}
		h.sendUser(u, frames[c], false)
	}
}

func (h *Hub) SendUpdate(ctx context.Context, t app.UpdateType, sendID, userID string, revision time.Time, acting string) {
	if h.next != nil {
		h.next.SendUpdate(ctx, t, sendID, userID, revision, acting)
	}
	h.sendUser(userID, invocation("", t, idUserDatePayload(sendID, userID, revision)), false)
}

func (h *Hub) AuthRequest(ctx context.Context, userID, id, acting string) {
	if h.next != nil {
		h.next.AuthRequest(ctx, userID, id, acting)
	}
	h.sendUser(userID, invocation(h.contextFor(ctx, acting)(userID), app.AuthRequest, idUserPayload(id, userID)), false)
}

// AuthResponse tells the user's devices and the (anonymous) requesting
// device, which subscribed to the request id.
func (h *Hub) AuthResponse(ctx context.Context, userID, id, acting string) {
	if h.next != nil {
		h.next.AuthResponse(ctx, userID, id, acting)
	}
	h.sendUser(userID, invocation(h.contextFor(ctx, acting)(userID), app.AuthRequestResponse, idUserPayload(id, userID)), false)
	h.sendAnon(id, anonymousInvocation(app.AuthRequestResponse, userID, id))
}
