package twofactor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/api/identity"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// emailData is stored in twofactor.data for email 2FA (type 1) and for a
// pending setup (type 1002).
//
// Deviation from upstream: codes are stored as keyed hashes, not in clear,
// and an expired code is refused before it is compared. Like upstream, a
// login code is bound to the device whose login asked for it (upstream keys
// its OTP provider by user, stamp and device identifier): a code mailed for
// device A completes no login on device B, and a request from B does not
// replace A's pending code.
type emailData struct {
	Email string      `json:"email"`
	Codes []emailCode `json:"codes,omitempty"`
}

// emailCode is one pending code. Device is the device identifier of the login
// that requested it; the setup code (type 1002) has none.
type emailCode struct {
	Device    string `json:"device"`
	TokenHash string `json:"tokenHash"`
	TokenSent int64  `json:"tokenSent"` // unix seconds
	Attempts  int    `json:"attempts"`
}

// maxEmailCodes bounds the pending codes of one account, so requests naming
// many device identifiers cannot grow the row without limit; the oldest is
// dropped first.
const maxEmailCodes = 8

// find returns the index of the code of device, or -1.
func (ed emailData) find(device string) int {
	for i, c := range ed.Codes {
		if c.Device == device {
			return i
		}
	}
	return -1
}

// with returns the codes with device's code replaced by a fresh one, expired
// codes of other devices dropped and the list capped.
func (ed emailData) with(device, hash string, now time.Time, expiry time.Duration) emailData {
	next := emailData{Email: ed.Email}
	for _, c := range ed.Codes {
		if c.Device != device && now.Sub(time.Unix(c.TokenSent, 0)) <= expiry {
			next.Codes = append(next.Codes, c)
		}
	}
	next.Codes = append(next.Codes, emailCode{Device: device, TokenHash: hash, TokenSent: now.Unix()})
	if n := len(next.Codes); n > maxEmailCodes {
		next.Codes = next.Codes[n-maxEmailCodes:]
	}
	return next
}

// without returns ed minus the code of device.
func (ed emailData) without(device string) emailData {
	next := emailData{Email: ed.Email}
	for _, c := range ed.Codes {
		if c.Device != device {
			next.Codes = append(next.Codes, c)
		}
	}
	return next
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

// issueEmailCode stores a fresh code for device in the row (replacing that
// device's previous one, keeping the other devices' codes) and mails it. exists
// says whether the row is already stored; an existing row is changed by
// compare-and-swap, so two devices asking at once both keep their code.
func (h *handler) issueEmailCode(ctx context.Context, tf *model.TwoFactor, device string, exists bool) error {
	code := crypto.RandomDigits(h.s.emailTokenSize)
	hash := crypto.HashCode(h.d.CodeKey, crypto.PurposeEmail2FA, code)
	now := h.d.Now()
	var email string
	for try := 0; ; try++ {
		ed, err := parseEmailData(tf.Data)
		if err != nil {
			return httpx.Internal(err)
		}
		email = ed.Email
		next := ed.with(device, hash, now, h.s.emailExpiry)
		if !exists {
			tf.Data = next.json()
			if err := h.d.Store.UpsertTwoFactor(ctx, tf); err != nil {
				return httpx.Internal(err)
			}
			break
		}
		ok, err := h.d.Store.SwapTwoFactorData(ctx, tf.UserID, tf.Type, tf.Data, next.json())
		if err != nil {
			return httpx.Internal(err)
		}
		if ok {
			break
		}
		if try >= 5 {
			return httpx.Internal(errors.New("email 2FA row kept changing"))
		}
		if tf, err = h.d.Store.GetTwoFactor(ctx, tf.UserID, tf.Type); err != nil {
			return httpx.Internal(err)
		}
	}
	if err := h.d.Mailer.SendTwoFactorEmail(ctx, email, code); err != nil {
		return httpx.Internal(err)
	}
	return nil
}

// consumeEmailCode checks code against the code issued to device and, on
// success, clears it so it is single use. A code issued to another device never
// matches. Wrong codes count attempts; after the limit the code is dropped. The
// row is only rewritten if nobody changed it meanwhile, so two concurrent
// requests cannot both use one code.
func (h *handler) consumeEmailCode(ctx context.Context, tf *model.TwoFactor, device, code string) (bool, error) {
	ed, err := parseEmailData(tf.Data)
	if err != nil {
		return false, err
	}
	i := ed.find(device)
	if i < 0 || ed.Codes[i].TokenHash == "" {
		return false, nil
	}
	orig := tf.Data
	cur := ed.Codes[i]
	next := ed.without(device)
	if h.d.Now().Sub(time.Unix(cur.TokenSent, 0)) > h.s.emailExpiry {
		_, err := h.d.Store.SwapTwoFactorData(ctx, tf.UserID, tf.Type, orig, next.json())
		return false, err
	}
	// Spend the attempt before comparing (compare-and-swap): concurrent
	// requests that read the same row cannot all compare, so a burst gets
	// no more guesses than the attempt limit.
	charged := ed
	charged.Codes = append([]emailCode(nil), ed.Codes...)
	charged.Codes[i].Attempts++
	chargedData := charged.json()
	ok, err := h.d.Store.SwapTwoFactorData(ctx, tf.UserID, tf.Type, orig, chargedData)
	if err != nil || !ok {
		return false, err
	}
	if !crypto.CodeMatches(h.d.CodeKey, crypto.PurposeEmail2FA, strings.TrimSpace(code), cur.TokenHash) {
		if charged.Codes[i].Attempts >= h.s.emailAttempts {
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
	tf.Data = emailData{Email: email}.json()
	if err := h.issueEmailCode(ctx, tf, "", false); err != nil {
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
	ok, err := h.consumeEmailCode(ctx, tf, "", string(req.Token))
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
	h.notifyAdded(ctx, u)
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
	removed := false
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
		removed = true
	case !errors.Is(err, store.ErrNotFound):
		return httpx.Internal(err)
	}
	if err := h.afterRemoval(ctx, u, removed); err != nil {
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
	// Same failure accounting as the password login (app.Limiters.LoginBlocked
	// and identity.PasswordThrottle), with the same device lookup.
	var account *model.User
	if err == nil {
		account = u
	}
	knownDev := identity.LookupKnownDevice(ctx, h.d, account, req.DeviceIdentifier)
	known := knownDev != nil
	// Charged before the password is compared, given back once it checked out.
	refund, allowed := h.d.Limits.LoginAttempt(acct, ip, known)
	if !allowed {
		return httpx.TooManyRequests()
	}
	// The code is bound to the requesting device, so one must be named (the
	// official clients always send it).
	noDevice := req.DeviceIdentifier == "" || len(req.DeviceIdentifier) > 128
	// A master password check is counted per address like the password
	// grant's (identity.PasswordThrottle); decided from the request alone,
	// so an address without an account is counted the same way.
	var attempt *identity.PasswordAttempt
	if req.MasterPasswordHash != "" && !noDevice {
		var terr error
		if attempt, terr = h.pw.Begin(ctx, email, knownDev, httpx.TooManyRequests()); terr != nil {
			refund()
			return terr
		}
	}
	fail := func() error { return generic }
	if err != nil || noDevice {
		crypto.DummyVerify(req.MasterPasswordHash, h.d.Config.PasswordIterations)
		attempt.Failed(ctx, nil)
		return fail()
	}
	switch {
	case req.MasterPasswordHash != "":
		if !u.HasMasterPassword() {
			// The same hashing work as a wrong password.
			crypto.DummyVerify(req.MasterPasswordHash, h.d.Config.PasswordIterations)
			attempt.Failed(ctx, nil)
			return fail()
		}
		if !accounts.CheckPassword(u, req.MasterPasswordHash) {
			attempt.Failed(ctx, u)
			return fail()
		}
		if err := attempt.Succeeded(ctx); err != nil {
			return err
		}
	case req.SsoEmail2FaSessionToken != "":
		// Handed out with the 2FA prompt of an SSO login: the provider was
		// the first factor. Bound to the user and the device of that login.
		c := &auth.SSOEmail2FAClaims{}
		if h.d.Auth.Verify(auth.KindSSOEmail2FA, req.SsoEmail2FaSessionToken, c) != nil ||
			c.Subject != u.ID || c.Device != req.DeviceIdentifier {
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
	// The code is bound to the device of this login (see emailData).
	if err := h.issueEmailCode(ctx, tf, req.DeviceIdentifier, true); err != nil {
		return err
	}
	return httpx.JSON(w, map[string]any{})
}
