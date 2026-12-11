package twofactor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// emailData is stored in twofactor.data for email 2FA (type 1) and for a
// pending setup (type 1002).
//
// Deviation from upstream: the code is stored as its SHA-256 hash, not in
// clear, and an expired code is refused before it is compared.
type emailData struct {
	Email     string `json:"email"`
	TokenHash string `json:"tokenHash,omitempty"`
	TokenSent int64  `json:"tokenSent"` // unix seconds
	Attempts  int    `json:"attempts"`
}

func parseEmailData(s string) (emailData, error) {
	var ed emailData
	err := json.Unmarshal([]byte(s), &ed)
	return ed, err
}

func (ed emailData) json() string {
	b, _ := json.Marshal(ed)
	return string(b)
}

// obscureEmail keeps the first two characters of a local part longer than
// three characters and the domain, as upstream does for the login prompt.
func obscureEmail(email string) string {
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		return strings.Repeat("*", len([]rune(email)))
	}
	name, domain := []rune(email[:at]), email[at+1:]
	keep := 0
	if len(name) > 3 {
		keep = 2
	}
	return string(name[:keep]) + strings.Repeat("*", len(name)-keep) + "@" + domain
}

// issueEmailCode stores a fresh code in the row (replacing any previous
// one) and mails it.
func (h *handler) issueEmailCode(ctx context.Context, tf *model.TwoFactor, ed emailData) error {
	code := crypto.RandomDigits(h.s.emailTokenSize)
	ed.TokenHash, ed.TokenSent, ed.Attempts = crypto.HashCode(h.d.CodeKey, crypto.PurposeEmail2FA, code), h.d.Now().Unix(), 0
	tf.Data = ed.json()
	if err := h.d.Store.UpsertTwoFactor(ctx, tf); err != nil {
		return httpx.Internal(err)
	}
	if err := h.d.Mailer.SendTwoFactorEmail(ctx, ed.Email, code); err != nil {
		return httpx.Internal(err)
	}
	return nil
}

// consumeEmailCode checks code against the row and, on success, clears it so
// it is single use. Wrong codes count attempts; after the limit the code is
// dropped. The row is only rewritten if nobody changed it meanwhile, so two
// concurrent requests cannot both use one code.
func (h *handler) consumeEmailCode(ctx context.Context, tf *model.TwoFactor, code string) (bool, error) {
	ed, err := parseEmailData(tf.Data)
	if err != nil {
		return false, err
	}
	if ed.TokenHash == "" {
		return false, nil
	}
	orig := tf.Data
	next := ed
	next.TokenHash, next.Attempts = "", 0
	if h.d.Now().Sub(time.Unix(ed.TokenSent, 0)) > h.s.emailExpiry {
		_, err := h.d.Store.SwapTwoFactorData(ctx, tf.UserID, tf.Type, orig, next.json())
		return false, err
	}
	// Spend the attempt before comparing (compare-and-swap): concurrent
	// requests that read the same row cannot all compare, so a burst gets
	// no more guesses than the attempt limit.
	charged := ed
	charged.Attempts++
	chargedData := charged.json()
	ok, err := h.d.Store.SwapTwoFactorData(ctx, tf.UserID, tf.Type, orig, chargedData)
	if err != nil || !ok {
		return false, err
	}
	if !crypto.CodeMatches(h.d.CodeKey, crypto.PurposeEmail2FA, strings.TrimSpace(code), ed.TokenHash) {
		if charged.Attempts >= h.s.emailAttempts {
			_, err := h.d.Store.SwapTwoFactorData(ctx, tf.UserID, tf.Type, chargedData, next.json())
			return false, err
		}
		return false, nil
	}
	return h.d.Store.SwapTwoFactorData(ctx, tf.UserID, tf.Type, chargedData, next.json())
}

func emailBody(enabled bool, email *string, object string) map[string]any {
	return map[string]any{
		"email":   map[string]any{"enabled": enabled, "email": email},
		"enabled": enabled,
		"object":  object,
	}
}

func (h *handler) getEmail(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var sd secretData
	if err := h.decode(w, r, &sd); err != nil {
		return err
	}
	if err := h.verifySecret(ctx, u, sd); err != nil {
		return err
	}
	enabled, binding := false, ""
	var email *string
	tf, err := h.d.Store.GetTwoFactor(ctx, u.ID, TypeEmail)
	switch {
	case err == nil:
		ed, err := parseEmailData(tf.Data)
		if err != nil {
			return httpx.Internal(err)
		}
		enabled, binding, email = tf.Enabled, ed.Email, &ed.Email
	case !errors.Is(err, store.ErrNotFound):
		return httpx.Internal(err)
	}
	tok, err := h.verifyToken(u, TypeEmail, enabled, binding)
	if err != nil {
		return httpx.Internal(err)
	}
	body := emailBody(enabled, email, "twoFactorEmail")
	body["userVerificationToken"] = tok
	return httpx.JSON(w, body)
}

func (h *handler) sendEmailSetup(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		Email                 string `json:"email"`
		UserVerificationToken string `json:"userVerificationToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if _, err := h.checkVerifyToken(u, req.UserVerificationToken, TypeEmail); err != nil {
		return err
	}
	if !h.s.emailEnabled {
		return httpx.BadRequest("Email 2FA is disabled.")
	}
	email := store.NormalizeEmail(req.Email)
	if !accounts.ValidEmail(email) {
		return httpx.BadRequest("Invalid email address.")
	}
	if !h.d.Limits.TwoFactor.Allow("mail:" + u.ID) {
		return httpx.TooManyRequests()
	}
	tf := &model.TwoFactor{ID: crypto.NewUUID(), UserID: u.ID, Type: typeEmailVerificationChallenge, Enabled: true}
	if err := h.issueEmailCode(ctx, tf, emailData{Email: email}); err != nil {
		return err
	}
	return httpx.JSON(w, map[string]any{})
}

func (h *handler) activateEmail(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		Email                 string               `json:"email"`
		Token                 httpx.NumberOrString `json:"token"`
		UserVerificationToken string               `json:"userVerificationToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if _, err := h.checkVerifyToken(u, req.UserVerificationToken, TypeEmail); err != nil {
		return err
	}
	// Charged before the comparison, given back only when the code was right.
	limKey := "2fa:" + u.ID
	if !h.d.Limits.TwoFactor.Allow(limKey) {
		return httpx.TooManyRequests()
	}
	tf, err := h.d.Store.GetTwoFactor(ctx, u.ID, typeEmailVerificationChallenge)
	if errors.Is(err, store.ErrNotFound) {
		return httpx.BadRequest("Invalid token.")
	}
	if err != nil {
		return httpx.Internal(err)
	}
	ed, err := parseEmailData(tf.Data)
	if err != nil {
		return httpx.Internal(err)
	}
	if ed.Email != store.NormalizeEmail(req.Email) {
		return httpx.BadRequest("Invalid token.")
	}
	ok, err := h.consumeEmailCode(ctx, tf, string(req.Token))
	if err != nil {
		return httpx.Internal(err)
	}
	if !ok {
		return httpx.BadRequest("Invalid token.")
	}
	h.d.Limits.TwoFactor.Refund(limKey)
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if _, err := tx.DeleteTwoFactor(ctx, u.ID, typeEmailVerificationChallenge); err != nil {
			return err
		}
		return tx.UpsertTwoFactor(ctx, &model.TwoFactor{ID: crypto.NewUUID(), UserID: u.ID, Type: TypeEmail,
			Enabled: true, Data: emailData{Email: ed.Email}.json()})
	})
	if err != nil {
		return httpx.Internal(err)
	}
	h.logEvent(ctx, eventUserUpdated2fa, u, deviceType(ctx))
	return httpx.JSON(w, emailBody(true, &ed.Email, "twoFactorEmailUpdate"))
}

func (h *handler) disableEmail(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		UserVerificationToken string `json:"userVerificationToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	c, err := h.checkVerifyToken(u, req.UserVerificationToken, TypeEmail)
	if err != nil {
		return err
	}
	tf, err := h.d.Store.GetTwoFactor(ctx, u.ID, TypeEmail)
	switch {
	case err == nil:
		ed, err := parseEmailData(tf.Data)
		if err != nil {
			return httpx.Internal(err)
		}
		if !crypto.ConstantTimeEqual(c.Binding, ed.Email) {
			return httpx.BadRequest(msgVerifyFailed)
		}
		if _, err := h.d.Store.DeleteTwoFactor(ctx, u.ID, TypeEmail); err != nil {
			return httpx.Internal(err)
		}
		h.logEvent(ctx, eventUserDisabled2fa, u, deviceType(ctx))
	case !errors.Is(err, store.ErrNotFound):
		return httpx.Internal(err)
	}
	if err := h.afterRemoval(ctx, u); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

// sendEmailLogin mails a login code before the user is authenticated. The
// caller proves the first factor again (master password hash or an approved
// auth request). Every failure, including unknown accounts, answers the same
// message after the same hashing work, so the endpoint does not reveal which
// accounts exist; failures are charged to the account budget.
func (h *handler) sendEmailLogin(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var req struct {
		Email                   string `json:"email"`
		MasterPasswordHash      string `json:"masterPasswordHash"`
		DeviceIdentifier        string `json:"deviceIdentifier"`
		AuthRequestID           string `json:"authRequestId"`
		AuthRequestAccessCode   string `json:"authRequestAccessCode"`
		SsoEmail2FaSessionToken string `json:"ssoEmail2FaSessionToken"`
	}
	if err := httpx.DecodeJSON(w, r, httpx.MaxUnauthBody, &req); err != nil {
		return err
	}
	if !h.s.emailEnabled {
		return httpx.BadRequest("Email 2FA is disabled.")
	}
	generic := httpx.BadRequest("Cannot send two-factor email.")
	email := store.NormalizeEmail(req.Email)
	acct := "acct:" + email
	ip, _ := httpx.ClientIP(ctx)
	u, err := h.d.Store.GetUserByEmail(ctx, email)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return httpx.Internal(err)
	}
	// Same failure accounting as the password login (app.Limiters.LoginBlocked).
	known := false
	if err == nil && req.DeviceIdentifier != "" && len(req.DeviceIdentifier) <= 128 {
		_, derr := h.d.Store.GetDevice(ctx, req.DeviceIdentifier, u.ID)
		known = derr == nil
	}
	// Charged before the password is compared, given back once it checked out.
	refund, allowed := h.d.Limits.LoginAttempt(acct, ip, known)
	if !allowed {
		return httpx.TooManyRequests()
	}
	fail := func() error { return generic }
	if err != nil {
		crypto.DummyVerify(req.MasterPasswordHash, h.d.Config.PasswordIterations)
		return fail()
	}
	switch {
	case req.MasterPasswordHash != "":
		if !u.HasMasterPassword() || !accounts.CheckPassword(u, req.MasterPasswordHash) {
			return fail()
		}
	case req.AuthRequestID != "" && req.AuthRequestAccessCode != "":
		if h.d.Hooks.AuthRequests().VerifyLogin(ctx, u.ID, req.AuthRequestID, req.AuthRequestAccessCode, req.DeviceIdentifier, ip) != nil {
			crypto.DummyVerify(req.AuthRequestAccessCode, h.d.Config.PasswordIterations)
			return fail()
		}
	default:
		crypto.DummyVerify(req.MasterPasswordHash, h.d.Config.PasswordIterations)
		return fail()
	}
	refund()
	tf, err := h.d.Store.GetTwoFactor(ctx, u.ID, TypeEmail)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !tf.Enabled) {
		return generic
	}
	if err != nil {
		return httpx.Internal(err)
	}
	if !h.d.Limits.TwoFactor.Allow("mail:" + u.ID) {
		return httpx.TooManyRequests()
	}
	ed, err := parseEmailData(tf.Data)
	if err != nil {
		return httpx.Internal(err)
	}
	if err := h.issueEmailCode(ctx, tf, ed); err != nil {
		return err
	}
	return httpx.JSON(w, map[string]any{})
}
