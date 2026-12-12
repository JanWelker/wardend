package notify

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/store"
)

// wsAPI serves the websocket endpoints.
type wsAPI struct {
	d   *app.Deps
	hub *Hub
}

func (a *wsAPI) register(r *httpx.Router) {
	// Both spellings: clients append the path to the notifications URL.
	r.Handle("GET /notifications/hub", a.serveHub)
	r.Handle("POST /notifications/hub/negotiate", a.negotiate)
	anon := r.With(httpx.RateLimitIP(a.d.Limits.Unauth))
	anon.Handle("GET /notifications/anonymous-hub", a.serveAnonymous)
	anon.Handle("POST /notifications/anonymous-hub/negotiate", a.negotiateAnonymous)
}

// originAllowed applies the CORS policy to websocket upgrades: no Origin
// (non-browser clients), the server's own origin and the desktop/Safari
// origins are fine. Browser extensions connect with their extension origin.
// Authentication uses a token, not cookies, so a cross-site page cannot ride
// on a victim's session anyway; this is defence in depth.
func (a *wsAPI) originAllowed(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" || o == a.d.Config.DomainOrigin || o == "file://" || o == "bw-desktop-file://bundle" {
		return true
	}
	u, err := url.Parse(o)
	if err != nil {
		return false
	}
	switch u.Scheme {
	case "chrome-extension", "moz-extension", "safari-web-extension", "ms-browser-extension":
		return true
	}
	return false
}

// tokenOf returns the access token: query parameter (browsers cannot set
// headers on websockets) or Authorization header.
func tokenOf(r *http.Request) string {
	if t := r.URL.Query().Get("access_token"); t != "" {
		return t
	}
	return auth.BearerToken(r)
}

// authenticate validates the token exactly like Deps.RequireAuth (signature,
// expiry, user enabled, security stamp, device). Failures are charged to the
// per-IP limiter so tokens cannot be ground through this endpoint.
func (a *wsAPI) authenticate(r *http.Request) (*auth.Identity, error) {
	key := "ws:" + httpx.IPKey(clientIP(r))
	if a.d.Limits.Unauth.Blocked(key) {
		return nil, httpx.TooManyRequests()
	}
	tok := tokenOf(r)
	if tok == "" {
		a.d.Limits.Unauth.Allow(key)
		return nil, httpx.Unauthorized("Unauthorized.")
	}
	id, err := a.d.Auth.Authenticate(r.Context(), a.d.Store, tok)
	if err != nil {
		a.d.Limits.Unauth.Allow(key)
		a.d.Log.Debug("websocket authentication failed", "err", err.Error())
		return nil, httpx.Unauthorized("Unauthorized.")
	}
	return id, nil
}

func (a *wsAPI) negotiate(w http.ResponseWriter, r *http.Request) error {
	if _, err := a.authenticate(r); err != nil {
		return err
	}
	return negotiateResponse(w)
}

func (a *wsAPI) negotiateAnonymous(w http.ResponseWriter, _ *http.Request) error {
	return negotiateResponse(w)
}

// negotiateResponse is the SignalR negotiate answer for clients that do not
// skip negotiation: websockets only.
func negotiateResponse(w http.ResponseWriter) error {
	id := crypto.RandomToken(16)
	return httpx.JSON(w, map[string]any{
		"connectionId":     id,
		"connectionToken":  id,
		"negotiateVersion": 1,
		"availableTransports": []map[string]any{
			{"transport": "WebSockets", "transferFormats": []string{"Text", "Binary"}},
		},
	})
}

func clientIP(r *http.Request) (ip netip.Addr) {
	ip, _ = httpx.ClientIP(r.Context())
	return ip
}

func (a *wsAPI) accept(w http.ResponseWriter, r *http.Request) (*websocket.Conn, error) {
	if !a.originAllowed(r) {
		return nil, httpx.Forbidden("Forbidden.")
	}
	// Origin is checked above against the CORS policy.
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		// Accept already wrote the error response.
		return nil, errResponded
	}
	ws.SetReadLimit(maxClientMessage)
	return ws, nil
}

var errResponded = errors.New("response written")

func (a *wsAPI) serveHub(w http.ResponseWriter, r *http.Request) error {
	id, err := a.authenticate(r)
	if err != nil {
		return err
	}
	ws, err := a.accept(w, r)
	if err != nil {
		if errors.Is(err, errResponded) {
			return nil
		}
		return err
	}
	c := newConn(a.hub.ctx, ws, a.hub.opt.SendQueue, a.hub.clock())
	c.user, c.device, c.stamp = id.User.ID, id.Device.ID, id.User.SecurityStamp
	if err := a.hub.addUser(c); err != nil {
		ws.Close(websocket.StatusTryAgainLater, "too many connections")
		c.stop()
		return nil
	}
	defer a.hub.removeUser(c)
	a.hub.run(c, a.revalidate(c))
	return nil
}

// pendingAuthRequest checks that id is a pending, unexpired auth request:
// only those can be waited for, otherwise anyone could hold anonymous
// connections open for free. The id is random and only known to the
// requester, so misses are charged to the per-IP limiter.
func (a *wsAPI) pendingAuthRequest(r *http.Request, id string) error {
	key := "ws:" + httpx.IPKey(clientIP(r))
	if a.d.Limits.Unauth.Blocked(key) {
		return httpx.TooManyRequests()
	}
	req, err := a.d.Store.GetAuthRequest(r.Context(), id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return httpx.Internal(err)
	}
	if err != nil || req.CreationDate.Before(a.d.Now().Add(-authRequestTTL)) {
		a.d.Limits.Unauth.Allow(key)
		return httpx.BadRequest("Invalid token.")
	}
	return nil
}

func (a *wsAPI) serveAnonymous(w http.ResponseWriter, r *http.Request) error {
	tok := r.URL.Query().Get("Token")
	if tok == "" {
		tok = r.URL.Query().Get("token")
	}
	// Auth request ids are UUIDs; anything else cannot be subscribed to and
	// must not become a key in the registry.
	if !crypto.IsUUID(tok) {
		return httpx.BadRequest("Invalid token.")
	}
	if err := a.pendingAuthRequest(r, strings.ToLower(tok)); err != nil {
		return err
	}
	ws, err := a.accept(w, r)
	if err != nil {
		if errors.Is(err, errResponded) {
			return nil
		}
		return err
	}
	c := newConn(a.hub.ctx, ws, a.hub.opt.SendQueue, a.hub.clock())
	c.reqID, c.ipKey = strings.ToLower(tok), httpx.IPKey(clientIP(r))
	if err := a.hub.addAnon(c); err != nil {
		ws.Close(websocket.StatusTryAgainLater, "too many connections")
		c.stop()
		return nil
	}
	defer a.hub.removeAnon(c)
	a.hub.run(c, nil)
	return nil
}

// revalidate returns the periodic check of an authenticated connection: the
// user must still exist, be enabled and carry the security stamp the
// connection was opened with, and the device must still exist. This closes
// connections of sessions that were revoked without a Logout push. A store
// error other than "not found" (busy or unreachable database) is no answer:
// it yields sessionUnchecked, and writeLoop asks again on the next tick
// instead of closing every connection at once during a database blip.
func (a *wsAPI) revalidate(c *conn) func(context.Context) sessionCheck {
	return func(ctx context.Context) sessionCheck {
		u, err := a.d.Store.GetUser(ctx, c.user)
		if errors.Is(err, store.ErrNotFound) {
			return sessionEnded
		}
		if err != nil {
			return a.unchecked(ctx, err)
		}
		if !u.Enabled || !crypto.ConstantTimeEqual(u.SecurityStamp, c.stamp) {
			return sessionEnded
		}
		_, err = a.d.Store.GetDevice(ctx, c.device, c.user)
		switch {
		case err == nil:
			return sessionValid
		case errors.Is(err, store.ErrNotFound):
			return sessionEnded
		default:
			return a.unchecked(ctx, err)
		}
	}
}

// unchecked logs a failed check, except when the connection is ending anyway.
func (a *wsAPI) unchecked(ctx context.Context, err error) sessionCheck {
	if ctx.Err() == nil {
		a.d.Log.Warn("websocket: session check failed, retrying on the next tick", "err", httpx.LogErr(err))
	}
	return sessionUnchecked
}

// sessionCheck is the answer of a periodic session re-check.
type sessionCheck int

const (
	sessionValid     sessionCheck = iota
	sessionEnded                  // definite: user, stamp or device gone
	sessionUnchecked              // the store could not answer
)

// uncheckedTicks bounds how long a connection stays open while its session
// cannot be checked: after this many failed re-checks in a row (with the
// default 2 minute interval, 6 minutes without an answer) it ends, so a
// session revoked during a database outage does not stay connected for the
// length of the outage. Fail closed, but not on the first blip.
const uncheckedTicks = 3

// recheckState tracks the re-checks of one connection.
type recheckState struct{ unchecked int }

// keep reports whether the connection stays open after a check answered res.
func (r *recheckState) keep(res sessionCheck) bool {
	switch res {
	case sessionValid:
		r.unchecked = 0
		return true
	case sessionUnchecked:
		r.unchecked++
		return r.unchecked < uncheckedTicks
	default:
		return false
	}
}

// run serves c until it ends: reads the handshake, then pumps queued frames
// and pings out while a reader discards (and validates) client messages.
func (h *Hub) run(c *conn, valid func(context.Context) sessionCheck) {
	defer c.kill()
	ready := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c.kill()
		// Outside the request goroutine, so httpx.Recover does not cover
		// it: a panic ends this connection only.
		app.Protect(h.log, "websocket writer", func() { h.writeLoop(c, ready, valid) })
	}()
	h.readLoop(c, ready)
	c.kill()
	<-done
}

func (h *Hub) readLoop(c *conn, ready chan struct{}) {
	shaken := false
	for {
		wait := h.opt.ClientTimeout
		if !shaken {
			wait = h.opt.HandshakeWait
		}
		ctx, cancel := context.WithTimeout(c.ctx, wait)
		typ, msg, err := c.ws.Read(ctx)
		cancel()
		if err != nil {
			return
		}
		if !shaken {
			if typ != websocket.MessageText || ParseHandshake(msg) != nil {
				c.ws.Close(websocket.StatusPolicyViolation, "bad handshake")
				return
			}
			shaken = true
			close(ready)
			continue
		}
		if typ != websocket.MessageBinary || CheckClientMessage(msg) != nil {
			c.ws.Close(websocket.StatusPolicyViolation, "bad message")
			return
		}
	}
}

func (h *Hub) writeLoop(c *conn, ready <-chan struct{}, valid func(context.Context) sessionCheck) {
	select {
	case <-ready:
	case <-c.ctx.Done():
		return
	}
	write := func(typ websocket.MessageType, p []byte) bool {
		ctx, cancel := context.WithTimeout(c.ctx, h.opt.WriteTimeout)
		defer cancel()
		return c.ws.Write(ctx, typ, p) == nil
	}
	// The handshake answer is a binary message, like vaultwarden's, and goes
	// out before anything that was queued meanwhile.
	if !write(websocket.MessageBinary, handshakeResponse) {
		return
	}
	ping := time.NewTicker(h.opt.PingInterval)
	defer ping.Stop()
	var recheck <-chan time.Time
	var checks recheckState
	if valid != nil && h.opt.Revalidate > 0 {
		t := time.NewTicker(h.opt.Revalidate)
		defer t.Stop()
		recheck = t.C
	}
	lifetime := time.NewTimer(h.opt.AnonMaxLifetime)
	if valid != nil {
		lifetime.Stop() // authenticated connections have no fixed lifetime
	}
	defer lifetime.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case f := <-c.send:
			if f == nil { // close after the queue drained
				c.ws.Close(websocket.StatusNormalClosure, "")
				return
			}
			if !write(websocket.MessageBinary, f) {
				return
			}
		case <-ping.C:
			if !write(websocket.MessageBinary, pingFrame) {
				return
			}
		case <-recheck:
			if !checks.keep(valid(c.ctx)) {
				c.ws.Close(websocket.StatusPolicyViolation, "session ended")
				return
			}
		case <-lifetime.C:
			c.ws.Close(websocket.StatusNormalClosure, "expired")
			return
		}
	}
}
