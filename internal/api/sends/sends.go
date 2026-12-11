// Package sends implements sends: the owner API (/api/sends), file uploads,
// anonymous access (legacy /api/sends/access/{id} and the newer send_access
// grant with /api/sends/access), file downloads with short-lived tokens, the
// sync section, the purge job and the policy checks.
//
// Differences from upstream, all towards stricter behaviour:
//   - the stored password hash is never returned to the owner (a placeholder
//     marks "has a password");
//   - send password and email code attempts are rate limited per send
//     (charged before the check, so parallel guesses are limited too), not
//     only per IP, and codes are stored hashed and are single use;
//   - the access counter is incremented by one SQL statement that also
//     re-checks max access count, expiry, deletion date and disabled, so
//     parallel requests cannot exceed the limit;
//   - a file send is only reachable once its upload was validated, and file
//     sends whose upload never completed are purged after a day;
//   - uploads are streamed with a hard cap; a file whose size is outside the
//     announced size (+-1 MiB, like upstream) deletes the send. With a
//     per-user quota a file may not be larger than announced, and the quota
//     is re-checked with the real size when the upload completes.
package sends

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/store"
)

const (
	purgeInterval = 15 * time.Minute
	// unvalidatedMaxAge is how long a file send may wait for its upload.
	unvalidatedMaxAge = 24 * time.Hour
	// fileSizeLeeway is the tolerated difference between announced and
	// uploaded size (upstream: 1 MiB).
	fileSizeLeeway = 1 << 20
	// downloadTTL is the lifetime of a file download link.
	downloadTTL = 5 * time.Minute
	// accessTokenTTL is the lifetime of a send_access token.
	accessTokenTTL = 5 * time.Minute
	// otpTTL is the lifetime of an emailed code.
	otpTTL = 5 * time.Minute
	// sendPasswordIterations is the server-side PBKDF2 count for the
	// (already client-hashed) send password, as upstream.
	sendPasswordIterations = 100_000
)

type handler struct {
	d *app.Deps
	// passwords and otps charge every password / email code attempt per
	// send (otps per send and address). Each is its own limiter instance with
	// its own key bound, so floods of other limited keys (IPs, logins) cannot
	// evict their buckets, and buckets are only created for existing,
	// protected sends.
	passwords, otps *httpx.Limiter
	// Per-send ceilings: a larger budget over all clients of one send (and
	// address), refilling slowly. See guess.
	passwordsAll, otpsAll *httpx.Limiter
	// locks serialise uploads of one send.
	locks keyedMutex
}

// Register adds the sends routes and installs its hooks.
func Register(r *httpx.Router, d *app.Deps) error {
	cr := config.NewReader(d.Config.Lookup)
	perMinute := cr.Int("WARDEND_SEND_ACCESS_ATTEMPTS_PER_MINUTE", 3, 1, 1000)
	burst := cr.Int("WARDEND_SEND_ACCESS_ATTEMPTS_BURST", 5, 1, 1000)
	const ceilingBurst = 60 // guesses over all clients of one Send before the hourly rate applies
	perHour := cr.Int("WARDEND_SEND_ACCESS_SEND_ATTEMPTS_PER_HOUR", 300, 1, 100000)
	if err := cr.Err(); err != nil {
		return err
	}
	h := &handler{d: d,
		passwordsAll: httpx.NewLimiter(float64(perHour)/60, ceilingBurst, d.Config.RateLimitMaxKeys, d.Clock.Now),
		otpsAll:      httpx.NewLimiter(float64(perHour)/60, ceilingBurst, d.Config.RateLimitMaxKeys, d.Clock.Now),
		passwords:    httpx.NewLimiter(float64(perMinute), burst, d.Config.RateLimitMaxKeys, d.Clock.Now),
		otps:         httpx.NewLimiter(float64(perMinute), burst, d.Config.RateLimitMaxKeys, d.Clock.Now),
	}
	a := r.With(d.RequireAuth())
	unauth := r.With(httpx.RateLimitIP(d.Limits.Unauth))
	sendTok := unauth.With(h.requireSendAccess)

	a.Handle("GET /api/sends", h.list)
	a.Handle("GET /api/sends/{id}", h.get)
	a.Handle("POST /api/sends", h.createText)
	a.Handle("POST /api/sends/file/v2", h.createFileV2)
	a.Handle("POST /api/sends/file", h.createFileLegacy)
	a.Handle("GET /api/sends/{id}/file/{file_id}", h.renewUpload)
	a.Handle("POST /api/sends/{id}/file/{file_id}", h.upload)
	a.Handle("PUT /api/sends/{id}", h.update)
	a.Handle("DELETE /api/sends/{id}", h.delete)
	a.Handle("PUT /api/sends/{id}/remove-password", h.removePassword)
	a.Handle("PUT /api/sends/{id}/remove-auth", h.removePassword)

	// Anonymous.
	unauth.Handle("POST /api/sends/access/{access_id}", h.legacyAccess)
	unauth.Handle("POST /api/sends/{id}/access/file/{file_id}", h.legacyAccessFile)
	sendTok.Handle("POST /api/sends/access", h.tokenAccess)
	sendTok.Handle("POST /api/sends/access/file/{file_id}", h.tokenAccessFile)
	unauth.Handle("GET /api/sends/{id}/{file_id}", h.download)

	d.Hooks.RegisterGrant("send_access", h.sendAccessGrant)
	d.Hooks.RegisterSyncSection("sends", h.syncSection)
	d.Hooks.OnUserDeleteCleanup(h.userDeleteCleanup)
	d.Jobs.Every("sends-purge", purgeInterval, h.purge)
	return nil
}

func (h *handler) syncSection(ctx context.Context, userID string) (any, error) {
	list, err := h.d.Store.ListSends(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, s := range list {
		out = append(out, ownerView(s))
	}
	return out, nil
}

// userDeleteCleanup marks the files of the user's file sends inside the
// delete transaction; they are removed after it committed (the rows go with
// the user by cascade). A refused or rolled back deletion keeps the files.
func (h *handler) userDeleteCleanup(ctx context.Context, tx *store.Store, u *model.User) (*app.Removal, error) {
	list, err := tx.ListSends(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, s := range list {
		if s.Type == typeFile {
			ids = append(ids, s.ID)
		}
	}
	return h.d.PrepareRemoval(storage.Sends, ids...), nil
}

// beforeSendDelete is a test seam (export_test.go): it runs after the files
// of removeSend were marked, before the row is deleted, and may fail it.
var beforeSendDelete atomic.Pointer[func(id string) error]

// removeSend deletes a send, its files and notifies the owner's devices. The
// row goes first: files cannot be restored, so they are removed only once
// the send is gone (app.Removal).
func (h *handler) removeSend(ctx context.Context, s *model.Send, actingDevice string) error {
	var rm *app.Removal
	if s.Type == typeFile {
		rm = h.d.PrepareRemoval(storage.Sends, s.ID)
	}
	if f := beforeSendDelete.Load(); f != nil {
		if err := (*f)(s.ID); err != nil {
			rm.Cancel()
			return err
		}
	}
	if err := h.d.Store.DeleteSend(ctx, s.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		rm.Cancel()
		return err
	}
	rm.Done()
	h.touch(ctx, s, app.SyncSendDelete, actingDevice)
	return nil
}

// touch bumps the owner's revision date and pushes the change.
func (h *handler) touch(ctx context.Context, s *model.Send, t app.UpdateType, actingDevice string) {
	now := h.d.Now()
	if err := h.d.Store.TouchUser(ctx, s.UserID, now); err != nil {
		h.d.Log.Error("touch user after send change", "err", err)
	}
	h.d.Notifier.SendUpdate(ctx, t, s.ID, s.UserID, now, actingDevice)
}

func (h *handler) purge(ctx context.Context) error {
	now := h.d.Now()
	list, err := h.d.Store.ListSendsToPurge(ctx, now, now.Add(-unvalidatedMaxAge))
	if err != nil {
		return err
	}
	var errs []error
	for _, s := range list {
		if err := h.purgeOne(ctx, s.ID, now); err != nil {
			errs = append(errs, err)
		}
	}
	if err := h.d.Store.DeleteExpiredSendOTPs(ctx, now); err != nil {
		errs = append(errs, err)
	}
	if err := h.sweepRemovals(ctx, app.RemovalGrace); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// beforePurgeOne is a test seam (export_test.go): it runs in the purge job
// between listing a send and deleting it.
var beforePurgeOne atomic.Pointer[func(id string)]

// purgeOne deletes the send id if it is still due: the list of the purge job
// is stale by the time a send is deleted (its deletion date may have been
// moved, or its upload completed). It holds the send's lock, which uploads
// and edits hold too, and decides on the row read under it.
func (h *handler) purgeOne(ctx context.Context, id string, now time.Time) error {
	if f := beforePurgeOne.Load(); f != nil {
		(*f)(id)
	}
	unlock := h.locks.lock(id)
	defer unlock()
	s, err := h.d.Store.GetSend(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	expired := s.DeletionDate.Before(now)
	// Pending is the server-written column, not the data JSON (store.ListSendsToPurge).
	stale := s.Type == typeFile && s.CreationDate.Before(now.Add(-unvalidatedMaxAge)) && s.FilePending
	if !expired && !stale {
		return nil
	}
	return h.removeSend(ctx, s, "")
}

// sweepRemovals finishes Send file removals left by a crash or a failed
// removal (app.Deps.SweepRemovals): only marked directories whose Send is
// gone are removed.
func (h *handler) sweepRemovals(ctx context.Context, grace time.Duration) error {
	return h.d.SweepRemovals(ctx, storage.Sends, grace, func(ctx context.Context, id string) (bool, error) {
		_, err := h.d.Store.GetSend(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	})
}

func deviceID(ctx context.Context) string {
	if d := auth.Device(ctx); d != nil {
		return d.ID
	}
	return ""
}

// keyedMutex is a set of mutexes by key, freed when unused.
type keyedMutex struct {
	mu sync.Mutex
	m  map[string]*kmEntry
}

type kmEntry struct {
	mu   sync.Mutex
	refs int
}

func (k *keyedMutex) lock(key string) (unlock func()) {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*kmEntry{}
	}
	e := k.m[key]
	if e == nil {
		e = &kmEntry{}
		k.m[key] = e
	}
	e.refs++
	k.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
}
