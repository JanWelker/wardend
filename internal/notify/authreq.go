package notify

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Login with device. Flow: the new device (unauthenticated) POSTs a request
// with its public key and an access code and subscribes to the anonymous hub
// under the request id; an already logged-in device of the same user
// approves with PUT, sending the user key encrypted to that public key; the
// new device then fetches the answer with the access code and logs in
// through /identity/connect/token (grant password, auth_request=<id>,
// password=<access code>).

const (
	// authRequestTTL is how long a request can be answered and read
	// (AuthRequest_DeleteIfExpired upstream).
	authRequestTTL = 15 * time.Minute
	// authRequestLoginWindow is how long after creation the approved request
	// can still be used to log in (upstream: 5 minutes).
	authRequestLoginWindow = 5 * time.Minute
	// maxPendingPerUser caps unanswered requests per user, so nobody can
	// flood a victim's devices with approval prompts.
	maxPendingPerUser = 10

	eventUserRequestedDeviceApproval = 1010
	eventApprovedAuthRequest         = 1513
	eventRejectedAuthRequest         = 1514
)

type authRequestAPI struct{ d *app.Deps }

func (a *authRequestAPI) register(r *httpx.Router) {
	au := r.With(a.d.RequireAuth())
	unauth := r.With(httpx.RateLimitIP(a.d.Limits.Unauth))

	unauth.Handle("POST /api/auth-requests", a.create)
	unauth.Handle("GET /api/auth-requests/{id}/response", a.response)
	au.Handle("GET /api/auth-requests", a.pending)
	au.Handle("GET /api/auth-requests/pending", a.pending)
	au.Handle("GET /api/auth-requests/{id}", a.get)
	au.Handle("PUT /api/auth-requests/{id}", a.answer)
}

func (a *authRequestAPI) cutoff() time.Time { return a.d.Now().Add(-authRequestTTL) }

// authRequestJSON is the shape clients expect (AuthRequestResponseModel).
func (a *authRequestAPI) json(r *model.AuthRequest) map[string]any {
	var respDate any
	if r.ResponseDate != nil {
		respDate = store.FormatTime(*r.ResponseDate)
	}
	return map[string]any{
		"id":                      r.ID,
		"publicKey":               r.PublicKey,
		"requestDeviceIdentifier": r.RequestDeviceIdentifier,
		"requestDeviceTypeValue":  r.DeviceType,
		"requestDeviceType":       model.DeviceTypeName(r.DeviceType),
		"requestIpAddress":        r.RequestIP,
		"key":                     r.EncKey,
		"masterPasswordHash":      r.MasterPasswordHash,
		"creationDate":            store.FormatTime(r.CreationDate),
		"responseDate":            respDate,
		"requestApproved":         r.Approved != nil && *r.Approved,
		"origin":                  a.d.Config.DomainOrigin,
		"object":                  "auth-request",
	}
}

// deviceTypeHeader returns the Device-Type header, -1 when absent or invalid.
func deviceTypeHeader(r *http.Request) int {
	n, err := strconv.Atoi(r.Header.Get("Device-Type"))
	if err != nil {
		return -1
	}
	return n
}

type createReq struct {
	AccessCode       string `json:"accessCode"`
	DeviceIdentifier string `json:"deviceIdentifier"`
	Email            string `json:"email"`
	PublicKey        string `json:"publicKey"`
}

func (a *authRequestAPI) create(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in createReq
	if err := httpx.DecodeJSON(w, r, a.d.Config.MaxJSONBody, &in); err != nil {
		return err
	}
	email := store.NormalizeEmail(in.Email)
	// The public key is an RSA-2048 SPKI in base64 (~400 chars); the access
	// code a short random string.
	if email == "" || len(email) > 320 || in.AccessCode == "" || len(in.AccessCode) > 256 ||
		in.PublicKey == "" || len(in.PublicKey) > 2048 || !crypto.IsUUID(in.DeviceIdentifier) {
		return httpx.BadRequest("Invalid request.")
	}
	devType := deviceTypeHeader(r)
	ip := app.ClientIP(r)

	// Anti-enumeration (deviation from upstream, which answers "doesn't
	// exist" for unknown emails and devices): every outcome that does not
	// create a request returns a well-formed answer for a request that does
	// not exist, so the response says nothing about the account. The
	// requester never gets an approval; polling the id yields 404.
	fake := func() error {
		return httpx.JSON(w, a.json(&model.AuthRequest{
			ID: crypto.NewUUID(), PublicKey: in.PublicKey, RequestDeviceIdentifier: in.DeviceIdentifier,
			DeviceType: devType, RequestIP: ip, CreationDate: a.d.Now(),
		}))
	}

	u, err := a.d.Store.GetUserByEmail(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		return fake()
	}
	if err != nil {
		return httpx.Internal(err)
	}
	if !u.Enabled {
		return fake()
	}
	dev, err := a.d.Store.GetDevice(ctx, in.DeviceIdentifier, u.ID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && dev.Type != devType) {
		return fake()
	}
	if err != nil {
		return httpx.Internal(err)
	}
	n, err := a.d.Store.CountPendingAuthRequests(ctx, u.ID, a.cutoff())
	if err != nil {
		return httpx.Internal(err)
	}
	if n >= maxPendingPerUser {
		return fake()
	}

	req := &model.AuthRequest{
		ID: crypto.NewUUID(), UserID: u.ID, RequestDeviceIdentifier: dev.ID, DeviceType: devType,
		RequestIP: ip, AccessCodeHash: crypto.HashCode(a.d.CodeKey, crypto.PurposeAuthRequestCode, in.AccessCode), PublicKey: in.PublicKey,
		CreationDate: a.d.Now().UTC(),
	}
	if err := a.d.Store.CreateAuthRequest(ctx, req); err != nil {
		return httpx.Internal(err)
	}
	a.d.Notifier.AuthRequest(ctx, u.ID, req.ID, dev.ID)
	a.logEvent(ctx, eventUserRequestedDeviceApproval, u.ID, devType)
	return httpx.JSON(w, a.json(req))
}

func (a *authRequestAPI) logEvent(ctx context.Context, typ int, userID string, devType int) {
	e := app.Event{Type: typ, UserID: userID, DeviceType: devType}
	if ip, ok := httpx.ClientIP(ctx); ok {
		e.IP = ip
	}
	a.d.Hooks.Events().Log(ctx, e)
}

// load returns the user's own, unexpired request or a 404 (the same for
// other users' requests).
func (a *authRequestAPI) load(r *http.Request) (*model.AuthRequest, error) {
	id := r.PathValue("id")
	if !crypto.IsUUID(id) {
		return nil, httpx.NotFound("AuthRequest doesn't exist")
	}
	req, err := a.d.Store.GetAuthRequestForUser(r.Context(), id, auth.User(r.Context()).ID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && req.CreationDate.Before(a.cutoff())) {
		return nil, httpx.NotFound("AuthRequest doesn't exist")
	}
	if err != nil {
		return nil, httpx.Internal(err)
	}
	return req, nil
}

func (a *authRequestAPI) get(w http.ResponseWriter, r *http.Request) error {
	req, err := a.load(r)
	if err != nil {
		return err
	}
	return httpx.JSON(w, a.json(req))
}

func (a *authRequestAPI) pending(w http.ResponseWriter, r *http.Request) error {
	list, err := a.d.Store.ListPendingAuthRequests(r.Context(), auth.User(r.Context()).ID, a.cutoff())
	if err != nil {
		return httpx.Internal(err)
	}
	data := make([]map[string]any, 0, len(list))
	for _, req := range list {
		data = append(data, a.json(req))
	}
	return httpx.JSON(w, map[string]any{"data": data, "continuationToken": nil, "object": "list"})
}

type answerReq struct {
	DeviceIdentifier   string  `json:"deviceIdentifier"`
	Key                string  `json:"key"`
	MasterPasswordHash *string `json:"masterPasswordHash"`
	RequestApproved    bool    `json:"requestApproved"`
}

func (a *authRequestAPI) answer(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in answerReq
	if err := httpx.DecodeJSON(w, r, a.d.Config.MaxJSONBody, &in); err != nil {
		return err
	}
	req, err := a.load(r)
	if err != nil {
		return err
	}
	u, dev := auth.User(ctx), auth.Device(ctx)
	// The answering device must be the one that authenticated (upstream).
	if in.DeviceIdentifier != dev.ID {
		return httpx.NotFound("AuthRequest doesn't exist")
	}
	if req.Approved != nil || req.ResponseDate != nil {
		return httpx.BadRequest("An authentication request with the same device already exists")
	}
	now := a.d.Now().UTC()
	if in.RequestApproved {
		if !validApprovalKey(in.Key) || (in.MasterPasswordHash != nil && len(*in.MasterPasswordHash) > 1024) {
			return httpx.BadRequest("Invalid request.")
		}
		// Deviation from upstream: a device cannot approve its own request.
		// Login with device needs a second device; letting the requester
		// approve itself turned a stolen access token (no master password)
		// into a fresh device session with its own refresh token.
		if crypto.ConstantTimeEqual(dev.ID, req.RequestDeviceIdentifier) {
			return httpx.BadRequest("Invalid request.")
		}
		// Atomic: only one answer can win.
		ok, err := a.d.Store.ApproveAuthRequest(ctx, req.ID, u.ID, in.Key, in.MasterPasswordHash, dev.ID, now, a.cutoff())
		if err != nil {
			return httpx.Internal(err)
		}
		if !ok {
			return httpx.BadRequest("An authentication request with the same device already exists")
		}
		req.Approved, req.EncKey, req.MasterPasswordHash = ptr(true), &in.Key, in.MasterPasswordHash
		req.ResponseDate, req.ResponseDeviceID = &now, &dev.ID
		a.d.Notifier.AuthResponse(ctx, u.ID, req.ID, dev.ID)
		a.logEvent(ctx, eventApprovedAuthRequest, u.ID, dev.Type)
	} else {
		ok, err := a.d.Store.DenyAuthRequest(ctx, req.ID, u.ID, a.cutoff())
		if err != nil {
			return httpx.Internal(err)
		}
		if !ok {
			return httpx.BadRequest("An authentication request with the same device already exists")
		}
		req.ResponseDate = &now
		a.logEvent(ctx, eventRejectedAuthRequest, u.ID, dev.Type)
	}
	return httpx.JSON(w, a.json(req))
}

func ptr[T any](v T) *T { return &v }

// validApprovalKey reports whether key is what an approving client sends:
// the user key encrypted to the request's RSA public key, an EncString of
// type 4 (RSA-OAEP-SHA1, "4.<base64>") whose ciphertext is one RSA block of
// a 2048, 3072 or 4096 bit key. The server cannot check that it decrypts,
// but anything else is not a real approval.
func validApprovalKey(key string) bool {
	b64, ok := strings.CutPrefix(key, "4.")
	if !ok || len(key) > 8192 {
		return false
	}
	ct, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return false
	}
	switch len(ct) {
	case 256, 384, 512:
		return true
	}
	return false
}

// response is the unauthenticated poll of the requesting device. It proves
// itself with the access code (compared against the stored hash in constant
// time), the device type and the IP of the original request. All failures
// look the same.
func (a *authRequestAPI) response(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	notFound := httpx.NotFound("AuthRequest doesn't exist")
	id, code := r.PathValue("id"), r.URL.Query().Get("code")
	if !crypto.IsUUID(id) || code == "" || len(code) > 256 {
		return notFound
	}
	req, err := a.d.Store.GetAuthRequest(ctx, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return httpx.Internal(err)
	}
	// Always compare, also for unknown ids, so timing does not tell them apart.
	stored := crypto.HashCode(a.d.CodeKey, crypto.PurposeAuthRequestCode, "dummy")
	if req != nil {
		stored = req.AccessCodeHash
	}
	codeOK := crypto.CodeMatches(a.d.CodeKey, crypto.PurposeAuthRequestCode, code, stored)
	if req == nil || !codeOK || req.CreationDate.Before(a.cutoff()) ||
		req.DeviceType != deviceTypeHeader(r) || req.RequestIP != app.ClientIP(r) {
		return notFound
	}
	return httpx.JSON(w, a.json(req))
}

// ---- app.AuthRequests ----

type loginVerifier struct{ d *app.Deps }

var _ app.AuthRequests = loginVerifier{}

// VerifyLogin checks the access code of an approved, unused request of the
// user that was created at most 5 minutes ago from the same IP by the device
// that is now logging in. Unknown requests still cost one hash comparison.
func (v loginVerifier) VerifyLogin(ctx context.Context, userID, id, accessCode, deviceIdentifier string, ip netip.Addr) error {
	req, err := v.d.Store.GetAuthRequestForUser(ctx, id, userID)
	stored := crypto.HashCode(v.d.CodeKey, crypto.PurposeAuthRequestCode, "dummy")
	if err == nil {
		stored = req.AccessCodeHash
	}
	codeOK := crypto.CodeMatches(v.d.CodeKey, crypto.PurposeAuthRequestCode, accessCode, stored)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return app.ErrAuthRequestInvalid
		}
		return err
	}
	if !codeOK || req.UserID != userID || req.Approved == nil || !*req.Approved || req.AuthenticationDate != nil ||
		!v.d.Now().Before(req.CreationDate.Add(authRequestLoginWindow)) || req.RequestIP != ip.String() ||
		!crypto.ConstantTimeEqual(req.RequestDeviceIdentifier, deviceIdentifier) {
		return app.ErrAuthRequestInvalid
	}
	return nil
}

// MarkUsed consumes the request; only the first call returns true.
func (v loginVerifier) MarkUsed(ctx context.Context, id string) (bool, error) {
	return v.d.Store.MarkAuthRequestUsed(ctx, id, v.d.Now().UTC())
}

func purgeJob(d *app.Deps) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := d.Store.PurgeAuthRequests(ctx, d.Now().Add(-authRequestTTL))
		return err
	}
}
