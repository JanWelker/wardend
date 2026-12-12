package sends

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// inaccessibleMsg is the one message for every reason a send cannot be
// reached (missing, disabled, expired, exhausted, deleted), so recipients
// and attackers cannot tell them apart.
const inaccessibleMsg = "Send does not exist or is no longer available"

var errInaccessible = httpx.NotFound(inaccessibleMsg)

// Machine readable reasons of the send_access grant.
const (
	reasonSendIDInvalid   = "send_id_invalid"
	reasonSendIDRequired  = "send_id_required"
	reasonPwRequired      = "password_hash_b64_required"
	reasonPwInvalid       = "password_hash_b64_invalid"
	reasonEmailRequired   = "email_required"
	reasonEmailAndOTPReqd = "email_and_otp_required"
)

type failKind int

const (
	failNone failKind = iota
	failUnavailable
	failPasswordRequired
	failPasswordInvalid
	failEmailRequired
	failOTPRequired
	failRateLimited
)

// accessible reports whether the send may be accessed now. The access
// counter is re-checked atomically by RegisterSendAccess; this is for the
// paths that do not count.
func accessible(s *model.Send, now time.Time) bool {
	if !live(s, now) {
		return false
	}
	if s.MaxAccessCount != nil && s.AccessCount >= *s.MaxAccessCount {
		return false
	}
	if s.Type == typeFile && s.FilePending {
		return false
	}
	return true
}

// live reports whether the send is enabled, not expired and not past its
// deletion date (the part of accessible that ignores the access count).
func live(s *model.Send, now time.Time) bool {
	if s.Disabled || !now.Before(s.DeletionDate) {
		return false
	}
	return s.ExpirationDate == nil || now.Before(*s.ExpirationDate)
}

type credentials struct {
	password *string
	email    string
	otp      string
}

// authorize checks the send's protection against cred. Every password or
// code attempt is charged (see guess) before it is checked and refused once
// the budget runs dry, so a short password cannot be guessed at line speed,
// not even with parallel requests. A correct attempt is refunded.
func (h *handler) authorize(ctx context.Context, s *model.Send, cred credentials, allowEmail bool) failKind {
	if s.AuthType == authEmail {
		if !allowEmail || s.Emails == nil || *s.Emails == "" || !h.d.Config.MailEnabled() {
			return failUnavailable
		}
		return h.authorizeEmail(ctx, s, cred)
	}
	if len(s.PasswordHash) == 0 {
		return failNone
	}
	g := h.passwordGuard(ctx, s.ID)
	if g.blocked() {
		return failRateLimited
	}
	if cred.password == nil {
		return failPasswordRequired
	}
	// Charge the attempt before the (slow) check, so parallel guesses cannot
	// all pass an empty-bucket check before the first failure is charged.
	if !g.allow() {
		return failRateLimited
	}
	if !checkPassword(s, *cred.password) {
		return failPasswordInvalid
	}
	g.refund() // a correct password does not use up the guess budget
	return failNone
}

// otpMaxAttempts is how many guesses one emailed code allows, like the
// e-mail two-step login and protected-action codes.
const otpMaxAttempts = 3

// guess charges the attempts to open one Send. Two budgets apply to every
// attempt: a small one per Send and client address, so a stranger who holds
// the link can only exhaust their own, and a larger one per Send over all
// addresses that refills slowly (the long window), which still bounds
// guessing by an attacker with many addresses. The second one can be spent by
// many addresses together, so it is sized well above what the recipient
// needs and an attacker pays one wrong guess per token.
type guess struct {
	perClient, all    *httpx.Limiter
	clientKey, allKey string
	// charged is set once the per-Send budget took a token, so a refund does
	// not give back one that was never taken.
	chargedAll bool
}

func (h *handler) passwordGuard(ctx context.Context, sendID string) *guess {
	return &guess{perClient: h.passwords, all: h.passwordsAll, clientKey: sendID + "|" + clientKey(ctx), allKey: sendID}
}

func (h *handler) otpGuard(ctx context.Context, sendID, email string) *guess {
	k := sendID + ":" + email
	return &guess{perClient: h.otps, all: h.otpsAll, clientKey: k + "|" + clientKey(ctx), allKey: k}
}

func clientKey(ctx context.Context) string {
	ip, _ := httpx.ClientIP(ctx)
	return httpx.IPKey(ip)
}

// blocked reports whether this client has used up its own budget.
func (g *guess) blocked() bool { return g.perClient.Blocked(g.clientKey) }

// allow charges one attempt to both budgets before the secret is checked.
func (g *guess) allow() bool {
	if !g.perClient.Allow(g.clientKey) {
		return false
	}
	if !g.all.Allow(g.allKey) {
		g.perClient.Refund(g.clientKey)
		return false
	}
	g.chargedAll = true
	return true
}

// refund returns the charge of an attempt whose secret was correct.
func (g *guess) refund() {
	g.perClient.Refund(g.clientKey)
	if g.chargedAll {
		g.all.Refund(g.allKey)
	}
}

func (h *handler) authorizeEmail(ctx context.Context, s *model.Send, cred credentials) failKind {
	email := strings.ToLower(strings.TrimSpace(cred.email))
	if email == "" {
		return failEmailRequired
	}
	// An address that is not on the list gets the same answer as one that is,
	// without a mail, so the list cannot be probed.
	if !emailListed(*s.Emails, email) {
		return failOTPRequired
	}
	now := h.d.Now()
	if cred.otp == "" {
		cur, err := h.d.Store.GetSendOTP(ctx, s.ID, email)
		if err == nil && now.Add(time.Minute).Before(cur.ExpirationDate) {
			return failOTPRequired // the last code is still good for a minute
		}
		// Anyone can ask for this mail, and the owner chose the address: the
		// per-recipient and global mail limits apply as for every other mail
		// an anonymous request can trigger. A refused mail gets the same
		// answer as a sent one.
		if !h.d.MailAllowed(app.MailKindSendOTP, email) {
			h.d.Log.Info("mail suppressed by rate limit", "mail", app.MailKindSendOTP)
			return failOTPRequired
		}
		code := crypto.RandomDigits(6)
		otp := &model.SendOTP{SendID: s.ID, Email: email, CodeHash: crypto.HashCode(h.d.CodeKey, crypto.PurposeSendOTP, code),
			CreationDate: now, RevisionDate: now, ExpirationDate: now.Add(otpTTL)}
		if err := h.d.Store.UpsertSendOTP(ctx, otp); err != nil {
			h.d.Log.Error("store send otp", "err", err)
			return failUnavailable
		}
		if err := h.d.Mailer.SendSendOTP(ctx, email, code); err != nil {
			h.d.Log.Error("send otp mail", "err", err)
			_, _ = h.d.Store.ConsumeSendOTP(ctx, s.ID, email)
			return failUnavailable
		}
		return failOTPRequired
	}
	// Charged before the check, like passwords; only listed addresses of an
	// existing email-protected send get a bucket.
	g := h.otpGuard(ctx, s.ID, email)
	if !g.allow() {
		return failRateLimited
	}
	cur, err := h.d.Store.GetSendOTP(ctx, s.ID, email)
	if err != nil || !now.Before(cur.ExpirationDate) {
		return failOTPRequired
	}
	// Each code allows otpMaxAttempts guesses, counted before the compare
	// (parallel guesses cannot exceed it); after that the code is void and
	// the visitor has to ask for a new one. The two rate budgets above stay;
	// a wrong guess is charged once to each of them and once to the code.
	if ok, err := h.d.Store.ChargeSendOTPAttempt(ctx, s.ID, email, otpMaxAttempts); err != nil {
		h.d.Log.Error("charge send otp attempt", "err", err)
		return failUnavailable
	} else if !ok {
		return failOTPRequired
	}
	if !crypto.CodeMatches(h.d.CodeKey, crypto.PurposeSendOTP, strings.TrimSpace(cred.otp), cur.CodeHash) {
		if err := h.d.Store.VoidSendOTPIfSpent(ctx, s.ID, email, otpMaxAttempts); err != nil {
			h.d.Log.Error("void send otp", "err", err)
		}
		return failOTPRequired
	}
	if ok, err := h.d.Store.ConsumeSendOTP(ctx, s.ID, email); err != nil || !ok {
		return failOTPRequired // lost a race with a parallel request: the code is single use
	}
	g.refund()
	return failNone
}

// ---- send_access grant ----

func grantErr(status int, code, desc, reason string) *httpx.Error {
	return &httpx.Error{Status: status, Message: desc, Body: map[string]any{
		"error":                  code,
		"error_description":      desc,
		"send_access_error_type": reason,
	}}
}

type accessClaims struct {
	auth.Base
	Email string `json:"email,omitempty"`
	// Rev is the send's revision date when the token was issued. Owner
	// edits (including disabling or changing the password) move it, which
	// invalidates outstanding tokens; counting an access does not.
	Rev string `json:"rev"`
}

// sendRev is the revision of s as bound into access tokens.
func sendRev(s *model.Send) string { return store.FormatTime(s.RevisionDate) }

// staleToken reports whether the request carries a send_access token that
// was issued for an earlier revision of s. Requests without a token (the
// legacy endpoints) are never stale.
func staleToken(r *http.Request, s *model.Send) bool {
	c, ok := r.Context().Value(ctxKey{}).(*accessClaims)
	return ok && !crypto.ConstantTimeEqual(c.Rev, sendRev(s))
}

var errStaleToken = httpx.Unauthorized("Invalid token.")

func (h *handler) sendAccessGrant(w http.ResponseWriter, r *http.Request, f httpx.Form) error {
	if !h.d.Limits.Unauth.AllowIP(r) {
		return httpx.TooManyRequests()
	}
	ctx := r.Context()
	if f.Get("client_id") == "" {
		return grantErr(400, "invalid_request", "client_id cannot be blank", "")
	}
	ref := f.Get("send_id")
	if ref == "" {
		return grantErr(400, "invalid_request", "send_id cannot be blank", reasonSendIDRequired)
	}
	// Every reason a send cannot be reached answers identically (unknown id,
	// disabled, expired, exhausted, or email protection without mail). A
	// reachable protected send does say how to authenticate
	// (password_hash_b64_required / email_required) because official clients
	// prompt only on those answers; upstream's grant validator distinguishes
	// the same way. Anyone holding a still-valid send id can therefore learn
	// that it exists and how it is protected, but ids are 128-bit random, and
	// guesses are charged to the per-send limiter before they are checked.
	gone := grantErr(400, "invalid_grant", "send_id is invalid.", reasonSendIDInvalid)
	id, ok := parseSendRef(ref)
	if !ok {
		return gone
	}
	s, err := h.d.Store.GetSend(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return gone
	}
	if err != nil {
		return httpx.Internal(err)
	}
	if !accessible(s, h.d.Now()) {
		return gone
	}
	cred := credentials{email: f.Get("email"), otp: f.Get("otp")}
	if pw, ok := f.Lookup("password_hash_b64"); ok {
		cred.password = &pw
	}
	switch h.authorize(ctx, s, cred, true) {
	case failNone:
	case failUnavailable:
		return gone
	case failRateLimited:
		return httpx.TooManyRequests()
	case failPasswordRequired:
		return grantErr(400, "invalid_request", "password_hash_b64 is required.", reasonPwRequired)
	case failPasswordInvalid:
		return grantErr(400, "invalid_grant", "password_hash_b64 is invalid.", reasonPwInvalid)
	case failEmailRequired:
		return grantErr(400, "invalid_request", "email is required.", reasonEmailRequired)
	default:
		return grantErr(400, "invalid_request", "email and otp are required.", reasonEmailAndOTPReqd)
	}
	c := &accessClaims{Email: strings.ToLower(strings.TrimSpace(cred.email)), Rev: sendRev(s)}
	c.Subject = s.ID
	tok, err := h.d.Auth.Sign(auth.KindSendAccess, c, accessTokenTTL)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, map[string]any{
		"access_token": tok,
		"expires_in":   int(accessTokenTTL.Seconds()),
		"token_type":   "Bearer",
		"scope":        "api.send.access",
	})
}

type ctxKey struct{}

// requireSendAccess authenticates the bearer token of the send_access grant
// and stores its claims in the context. The revision it is bound to is
// checked against the send where the send is loaded (accessText/accessFile).
func (h *handler) requireSendAccess(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		c := &accessClaims{}
		if !ok || h.d.Auth.Verify(auth.KindSendAccess, tok, c) != nil || !crypto.IsUUID(c.Subject) || c.Rev == "" {
			httpx.WriteError(w, r, nil, httpx.Unauthorized("Invalid token."))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, c)))
	})
}

func tokenSendID(r *http.Request) string {
	if c, ok := r.Context().Value(ctxKey{}).(*accessClaims); ok {
		return c.Subject
	}
	return ""
}

func (h *handler) tokenAccess(w http.ResponseWriter, r *http.Request) error {
	return h.accessText(w, r, tokenSendID(r))
}

func (h *handler) tokenAccessFile(w http.ResponseWriter, r *http.Request) error {
	return h.accessFile(w, r, tokenSendID(r), r.PathValue("file_id"))
}

// ---- legacy endpoints (password in the body) ----

type legacyBody struct {
	Password *string `json:"password"`
}

func (h *handler) legacyLoad(w http.ResponseWriter, r *http.Request, ref string) (string, error) {
	id, ok := parseSendRef(ref)
	if !ok {
		return "", errInaccessible
	}
	var body legacyBody
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		return "", httpx.BadRequest("Could not read request body.")
	}
	if strings.TrimSpace(string(raw)) != "" {
		if err := httpx.DecodeJSONBytes(raw, &body); err != nil {
			return "", err
		}
	}
	ctx := r.Context()
	s, err := h.d.Store.GetSend(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return "", errInaccessible
	}
	if err != nil {
		return "", httpx.Internal(err)
	}
	if !accessible(s, h.d.Now()) {
		return "", errInaccessible
	}
	switch h.authorize(ctx, s, credentials{password: body.Password}, false) {
	case failNone:
		return s.ID, nil
	case failPasswordRequired:
		return "", httpx.Unauthorized("Password not provided.")
	case failPasswordInvalid:
		return "", httpx.BadRequest("Invalid password.")
	case failRateLimited:
		return "", httpx.TooManyRequests()
	default:
		return "", errInaccessible
	}
}

func (h *handler) legacyAccess(w http.ResponseWriter, r *http.Request) error {
	id, err := h.legacyLoad(w, r, r.PathValue("access_id"))
	if err != nil {
		return err
	}
	return h.accessText(w, r, id)
}

func (h *handler) legacyAccessFile(w http.ResponseWriter, r *http.Request) error {
	id, err := h.legacyLoad(w, r, r.PathValue("id"))
	if err != nil {
		return err
	}
	return h.accessFile(w, r, id, r.PathValue("file_id"))
}

// ---- shared access logic ----

// accessText returns the send to a recipient. Text sends count the access
// here; file sends count when the download link is requested.
func (h *handler) accessText(w http.ResponseWriter, r *http.Request, id string) error {
	ctx := r.Context()
	s, err := h.d.Store.GetSend(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return errInaccessible
	}
	if err != nil {
		return httpx.Internal(err)
	}
	if staleToken(r, s) {
		return errStaleToken
	}
	if !accessible(s, h.d.Now()) {
		return errInaccessible
	}
	if s.Type == typeText {
		ok, err := h.d.Store.RegisterSendAccess(ctx, s.ID, h.d.Now())
		if err != nil {
			return httpx.Internal(err)
		}
		if !ok {
			return errInaccessible
		}
		s.AccessCount++
		h.touch(ctx, s, app.SyncSendUpdate, "")
	}
	creator := ""
	if s.HideEmail != nil && !*s.HideEmail {
		if u, err := h.d.Store.GetUser(ctx, s.UserID); err == nil {
			creator = u.Email
		}
	}
	return httpx.JSON(w, accessView(s, creator))
}

func (h *handler) accessFile(w http.ResponseWriter, r *http.Request, id, fileID string) error {
	ctx := r.Context()
	s, err := h.d.Store.GetSend(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return errInaccessible
	}
	if err != nil {
		return httpx.Internal(err)
	}
	if staleToken(r, s) {
		return errStaleToken
	}
	if s.Type != typeFile || !accessible(s, h.d.Now()) || fileMetaOf(parseData(s.Data)).ID != fileID {
		return errInaccessible
	}
	ok, err := h.d.Store.RegisterSendAccess(ctx, s.ID, h.d.Now())
	if err != nil {
		return httpx.Internal(err)
	}
	if !ok {
		return errInaccessible
	}
	h.touch(ctx, s, app.SyncSendUpdate, "")
	c := &auth.SubjectClaims{}
	c.Subject = filePath(s.ID, fileID)
	tok, err := h.d.Auth.Sign(auth.KindSend, c, downloadTTL)
	if err != nil {
		return httpx.Internal(err)
	}
	url := strings.TrimRight(h.d.Config.Domain, "/") + "/api/sends/" + s.ID + "/" + fileID + "?t=" + tok
	return httpx.JSON(w, map[string]any{"object": "send-fileDownload", "id": fileID, "url": url})
}
