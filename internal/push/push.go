// Package push forwards notifications and device registrations to the
// Bitwarden push relay, so official mobile apps get push sync (port of
// vaultwarden src/api/push.rs). It is a decorator around app.Notifier and
// implements app.DevicePush; it knows nothing about the websocket hub.
//
// Delivery never blocks or fails a request: jobs go to a bounded queue
// served by a few workers; a full queue drops the job with a rate-limited
// warning, and only network errors and 5xx answers are retried, a bounded
// number of times with backoff. Shutdown drains the queue.
//
// Privacy: the relay receives device push tokens, user ids, device ids and
// event metadata (type, object id, revision date). Vault data (ciphers,
// folders, sends contents) is never sent.
//
// Differences from upstream: registration is asynchronous (a relay outage
// must not fail the token request), logouts carry no reason (the Notifier
// interface has none), and organization ids are not sent with device
// registrations (upstream leaves that as a TODO as well).
package push

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Register reads WARDEND_PUSH_* and installs the relay client when push is
// configured. It adds no routes. A half-configured setup fails startup.
func Register(_ *httpx.Router, d *app.Deps) error {
	rd := config.NewReader(d.Config.Lookup)
	s := SettingsFromEnv(rd)
	if err := rd.Err(); err != nil {
		return err
	}
	if !s.Enabled {
		return nil
	}
	_, err := Install(d, s)
	return err
}

// Install wires a Pusher into d: it wraps d.Notifier (the previous notifier
// keeps receiving every call), sets d.Push and drains the queue when the
// jobs context ends. Used by Register and by tests.
func Install(d *app.Deps, s Settings) (*Pusher, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	p := newPusher(d.Store, d.Log, d.Notifier, d.Now, s)
	d.Notifier = p
	d.Push = p
	d.Jobs.Service("push-relay", func(ctx context.Context) {
		<-ctx.Done()
		// ctx is already cancelled here; the drain needs a fresh deadline.
		dctx, cancel := context.WithTimeout(context.Background(), p.drain) //nolint:contextcheck // shutdown drain needs its own deadline after ctx ended
		defer cancel()
		if err := p.Close(dctx); err != nil { //nolint:contextcheck // shutdown drain needs its own deadline after ctx ended
			d.Log.Warn("push queue not fully drained", "err", err)
		}
	})
	d.Log.Info("push relay enabled", "relay", s.RelayURI, "identity", s.IdentityURI)
	return p, nil
}

type job struct {
	path string
	body []byte
}

// Pusher is the app.Notifier decorator and app.DevicePush implementation.
type Pusher struct {
	st    *store.Store
	log   *slog.Logger
	next  app.Notifier
	now   func() time.Time
	cl    *client
	instl string

	attempts int
	backoff  time.Duration
	drain    time.Duration

	mu     sync.RWMutex // guards closed and sends on ch
	closed bool
	ch     chan job
	wg     sync.WaitGroup
	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once

	dropped  atomic.Int64
	warnMu   sync.Mutex
	lastWarn map[string]time.Time // warning key -> last emitted
}

var (
	_ app.Notifier   = (*Pusher)(nil)
	_ app.DevicePush = (*Pusher)(nil)
)

func newPusher(st *store.Store, log *slog.Logger, next app.Notifier, now func() time.Time, s Settings) *Pusher {
	s.defaults()
	if log == nil {
		log = slog.Default()
	}
	if now == nil {
		now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &Pusher{
		st: st, log: log, next: next, now: now, cl: newClient(s, now), instl: s.InstallationID,
		attempts: s.MaxAttempts, backoff: s.Backoff, drain: s.DrainTimeout,
		ch: make(chan job, s.QueueSize), ctx: ctx, cancel: cancel, lastWarn: map[string]time.Time{},
	}
	for range s.Workers {
		p.wg.Add(1)
		go p.worker()
	}
	return p
}

// Close stops accepting jobs and waits for the queued ones until ctx ends,
// then aborts what is still running. It is safe to call more than once.
func (p *Pusher) Close(ctx context.Context) error {
	p.once.Do(func() {
		p.mu.Lock()
		p.closed = true
		close(p.ch)
		p.mu.Unlock()
	})
	done := make(chan struct{})
	go func() { p.wg.Wait(); close(done) }()
	select {
	case <-done:
		p.cancel()
		return nil
	case <-ctx.Done():
		p.cancel()
		<-done
		return errors.New("push: shutdown deadline reached, queued notifications abandoned")
	}
}

// enqueue never blocks: a full or closed queue drops the job.
func (p *Pusher) enqueue(path string, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		p.log.Error("push: encoding payload", "err", err)
		return
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.closed {
		select {
		case p.ch <- job{path: path, body: body}:
			return
		default:
		}
	}
	p.dropped.Add(1)
	p.warnLimited("queue", "push queue full or closed, dropping notifications")
}

// warnLimited logs at most one warning per key every 30 seconds and reports
// how many drops happened meanwhile.
func (p *Pusher) warnLimited(key, msg string, args ...any) {
	now := time.Now()
	p.warnMu.Lock()
	if last, ok := p.lastWarn[key]; ok && now.Sub(last) < 30*time.Second {
		p.warnMu.Unlock()
		return
	}
	p.lastWarn[key] = now
	p.warnMu.Unlock()
	if key == "queue" {
		args = append(args, "dropped_total", p.dropped.Load())
	}
	p.log.Warn(msg, args...)
}

func (p *Pusher) worker() {
	defer p.wg.Done()
	for j := range p.ch {
		// A panic ends this delivery only; the worker keeps serving the queue.
		app.Protect(p.log, "push delivery", func() { p.run(j) })
	}
}

func (p *Pusher) run(j job) {
	delay := p.backoff
	var err error
	for attempt := 1; attempt <= p.attempts; attempt++ {
		if err = p.cl.post(p.ctx, j.path, j.body); err == nil {
			return
		}
		if !retryable(err) || p.ctx.Err() != nil || attempt == p.attempts {
			break
		}
		// Up to 25% jitter so a recovering relay is not hit in lockstep.
		wait := delay + time.Duration(rand.Int64N(int64(delay)/4+1)) //nolint:gosec // jitter, not security
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-p.ctx.Done():
			t.Stop()
		}
		delay *= 2
	}
	// err carries the path and status only, never tokens or bodies.
	p.warnLimited("deliver", "push relay delivery failed", "err", err)
}

// ---- device registration ----

// RegisterDevice implements app.DevicePush.
func (p *Pusher) RegisterDevice(ctx context.Context, dev *model.Device) {
	if dev == nil || !app.IsPushDevice(dev.Type) || dev.PushToken == nil || *dev.PushToken == "" {
		return
	}
	pushID, err := p.st.EnsureDevicePushUUID(ctx, dev.ID, dev.UserID, crypto.NewUUID())
	if err != nil {
		p.log.Error("push: storing device push id", "err", err)
		return
	}
	p.enqueue("/push/register", map[string]any{
		"deviceId":       pushID,
		"pushToken":      *dev.PushToken,
		"userId":         dev.UserID,
		"type":           dev.Type,
		"identifier":     dev.ID,
		"installationId": p.instl,
	})
}

// UnregisterDevice implements app.DevicePush.
func (p *Pusher) UnregisterDevice(_ context.Context, pushID string) {
	if pushID == "" {
		return
	}
	p.enqueue("/push/delete", map[string]any{"id": pushID})
}

// LogoutUser implements app.DevicePush.
func (p *Pusher) LogoutUser(_ context.Context, userID string) {
	p.sendLogout(userID, nil, nil, p.now())
}

// ---- notifier ----

// envelope is the body of /push/send. clientType and installationId stay
// null: the relay fills them in from the installation the token belongs to.
type envelope struct {
	UserID         string  `json:"userId"`
	OrganizationID *string `json:"organizationId"`
	DeviceID       *string `json:"deviceId"`
	Identifier     *string `json:"identifier"`
	Type           int     `json:"type"`
	Payload        any     `json:"payload"`
	ClientType     *int    `json:"clientType"`
	InstallationID *string `json:"installationId"`
}

func date(t time.Time) string { return store.FormatTime(t) }

func (p *Pusher) hasPushDevice(ctx context.Context, userID string) bool {
	ok, err := p.st.UserHasPushDevice(ctx, userID)
	if err != nil {
		// Warn, not Debug: a failing query here once silently disabled all push.
		p.log.Warn("push: checking push devices", "err", err)
		return false
	}
	return ok
}

// acting returns the relay device id (push id) and the app device id of the
// acting device. The first is nil for a device that has no push id; both are
// nil without an acting device.
func (p *Pusher) acting(ctx context.Context, userID, deviceID string) (pushID, ident *string) {
	if deviceID == "" {
		return nil, nil
	}
	// Only a device of the recipient is named: the identifier is a capability
	// (clear-token, login with device), so it never goes with a message to
	// another user.
	dev, err := p.st.GetDevice(ctx, deviceID, userID)
	if err != nil {
		return nil, nil
	}
	ident = &deviceID
	if dev.PushUUID != nil && *dev.PushUUID != "" {
		pushID = dev.PushUUID
	}
	return pushID, ident
}

func (p *Pusher) send(e envelope) { p.enqueue("/push/send", e) }

// UserUpdate implements app.Notifier. Like upstream the acting device is
// excluded by its push id only (no identifier).
func (p *Pusher) UserUpdate(ctx context.Context, t app.UpdateType, userID string, revision time.Time, actingDeviceID string) {
	if p.next != nil {
		p.next.UserUpdate(ctx, t, userID, revision, actingDeviceID)
	}
	if !p.hasPushDevice(ctx, userID) {
		return
	}
	pushID, _ := p.acting(ctx, userID, actingDeviceID)
	p.send(envelope{UserID: userID, DeviceID: pushID, Type: int(t),
		Payload: map[string]any{"userId": userID, "date": date(revision)}})
}

// Logout implements app.Notifier.
func (p *Pusher) Logout(ctx context.Context, userID, actingDeviceID string) {
	if p.next != nil {
		p.next.Logout(ctx, userID, actingDeviceID)
	}
	if !p.hasPushDevice(ctx, userID) {
		return
	}
	pushID, ident := p.acting(ctx, userID, actingDeviceID)
	when := p.now()
	if u, err := p.st.GetUser(ctx, userID); err == nil {
		when = u.UpdatedAt
	}
	p.sendLogout(userID, pushID, ident, when)
}

func (p *Pusher) sendLogout(userID string, pushID, ident *string, when time.Time) {
	p.send(envelope{UserID: userID, DeviceID: pushID, Identifier: ident, Type: int(app.LogOut),
		Payload: map[string]any{"userId": userID, "date": date(when), "reason": nil}})
}

// FolderUpdate implements app.Notifier.
func (p *Pusher) FolderUpdate(ctx context.Context, t app.UpdateType, folderID, userID string, revision time.Time, actingDeviceID string) {
	if p.next != nil {
		p.next.FolderUpdate(ctx, t, folderID, userID, revision, actingDeviceID)
	}
	if !p.hasPushDevice(ctx, userID) {
		return
	}
	pushID, ident := p.acting(ctx, userID, actingDeviceID)
	p.send(envelope{UserID: userID, DeviceID: pushID, Identifier: ident, Type: int(t),
		Payload: map[string]any{"id": folderID, "userId": userID, "revisionDate": date(revision)}})
}

// CipherUpdate implements app.Notifier. As upstream, only a personal cipher
// of exactly one user is pushed: organization ciphers are not.
func (p *Pusher) CipherUpdate(ctx context.Context, t app.UpdateType, cipherID string, userIDs []string, orgID string, collectionIDs []string, revision time.Time, actingDeviceID string) {
	if p.next != nil {
		p.next.CipherUpdate(ctx, t, cipherID, userIDs, orgID, collectionIDs, revision, actingDeviceID)
	}
	if orgID != "" || len(userIDs) != 1 || !p.hasPushDevice(ctx, userIDs[0]) {
		return
	}
	userID := userIDs[0]
	pushID, ident := p.acting(ctx, userID, actingDeviceID)
	p.send(envelope{UserID: userID, DeviceID: pushID, Identifier: ident, Type: int(t),
		Payload: map[string]any{"id": cipherID, "userId": userID, "organizationId": nil,
			"collectionIds": nil, "revisionDate": date(revision)}})
}

// SendUpdate implements app.Notifier.
func (p *Pusher) SendUpdate(ctx context.Context, t app.UpdateType, sendID, userID string, revision time.Time, actingDeviceID string) {
	if p.next != nil {
		p.next.SendUpdate(ctx, t, sendID, userID, revision, actingDeviceID)
	}
	if !p.hasPushDevice(ctx, userID) {
		return
	}
	pushID, ident := p.acting(ctx, userID, actingDeviceID)
	p.send(envelope{UserID: userID, DeviceID: pushID, Identifier: ident, Type: int(t),
		Payload: map[string]any{"id": sendID, "userId": userID, "revisionDate": date(revision)}})
}

// AuthRequest implements app.Notifier.
func (p *Pusher) AuthRequest(ctx context.Context, userID, authRequestID, actingDeviceID string) {
	if p.next != nil {
		p.next.AuthRequest(ctx, userID, authRequestID, actingDeviceID)
	}
	p.authPush(ctx, app.AuthRequest, userID, authRequestID, actingDeviceID)
}

// AuthResponse implements app.Notifier.
func (p *Pusher) AuthResponse(ctx context.Context, userID, authRequestID, actingDeviceID string) {
	if p.next != nil {
		p.next.AuthResponse(ctx, userID, authRequestID, actingDeviceID)
	}
	p.authPush(ctx, app.AuthRequestResponse, userID, authRequestID, actingDeviceID)
}

func (p *Pusher) authPush(ctx context.Context, t app.UpdateType, userID, id, actingDeviceID string) {
	if !p.hasPushDevice(ctx, userID) {
		return
	}
	pushID, ident := p.acting(ctx, userID, actingDeviceID)
	p.send(envelope{UserID: userID, DeviceID: pushID, Identifier: ident, Type: int(t),
		Payload: map[string]any{"userId": userID, "id": id}})
}
