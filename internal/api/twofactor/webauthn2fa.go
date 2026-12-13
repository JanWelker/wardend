package twofactor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// WebAuthn security keys as a second factor. The keys of a user are one
// twofactor row (type 7) holding a JSON list; pending registration and login
// challenges are rows of type 1003 and 1004, taken (deleted) when answered so
// each challenge is single use.

const maxWebAuthnKeys = 5 // clients number keys 1..5

type waRegistration struct {
	ID         int                 `json:"id"`
	Name       string              `json:"name"`
	Migrated   bool                `json:"migrated"`
	Credential webauthn.Credential `json:"credential"`
}

type storedChallenge struct {
	Session webauthn.SessionData `json:"session"`
	Issued  int64                `json:"issued"` // unix seconds
}

var errWebAuthnUnavailable = httpx.BadRequest("Configured domain is not compatible with WebAuthn.")

func (h *handler) loadRegistrations(ctx context.Context, userID string) (bool, []waRegistration, error) {
	tf, err := h.d.Store.GetTwoFactor(ctx, userID, TypeWebAuthn)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	var regs []waRegistration
	if err := json.Unmarshal([]byte(tf.Data), &regs); err != nil {
		return false, nil, err
	}
	return tf.Enabled, regs, nil
}

func (h *handler) saveRegistrations(ctx context.Context, tx *store.Store, userID string, regs []waRegistration) error {
	b, err := json.Marshal(regs)
	if err != nil {
		return err
	}
	return tx.UpsertTwoFactor(ctx, &model.TwoFactor{ID: crypto.NewUUID(), UserID: userID, Type: TypeWebAuthn,
		Enabled: true, Data: string(b)})
}

func keysBinding(regs []waRegistration) string {
	ids := make([]string, len(regs))
	for i := range regs {
		ids[i] = itoa(regs[i].ID)
	}
	return strings.Join(ids, ",")
}

func keysJSON(regs []waRegistration) []any {
	out := make([]any, 0, len(regs))
	for i := range regs {
		r := &regs[i]
		out = append(out, map[string]any{"id": r.ID, "name": r.Name, "migrated": r.Migrated, "needsReview": false})
	}
	return out
}

func webAuthnBody(enabled bool, regs []waRegistration, object string) map[string]any {
	keys := keysJSON(regs)
	return map[string]any{
		"webAuthn": map[string]any{"enabled": enabled, "keys": keys},
		"enabled":  enabled,
		"keys":     keys,
		"object":   object,
	}
}

func waUserFor(u *model.User, regs []waRegistration) *waUser {
	wu := &waUser{id: userHandle(u.ID), name: u.Email, display: u.DisplayName()}
	for i := range regs {
		wu.creds = append(wu.creds, regs[i].Credential)
	}
	return wu
}

// checkWebAuthnToken verifies a setup token against the current key list,
// so a token minted before another tab changed the keys is refused.
func (h *handler) checkWebAuthnToken(u *model.User, tok string, enabled bool, regs []waRegistration) error {
	c, err := h.checkVerifyToken(u, tok, TypeWebAuthn)
	if err != nil {
		return err
	}
	if c.Enabled != enabled || !crypto.ConstantTimeEqual(c.Binding, keysBinding(regs)) {
		return httpx.BadRequest(msgVerifyFailed)
	}
	return nil
}

func (h *handler) getWebAuthn(w http.ResponseWriter, r *http.Request) error {
	if h.wa2fa == nil {
		return errWebAuthnUnavailable
	}
	ctx := r.Context()
	u := auth.User(ctx)
	var sd secretData
	if err := h.decode(w, r, &sd); err != nil {
		return err
	}
	if err := h.verifySecret(ctx, u, sd); err != nil {
		return err
	}
	enabled, regs, err := h.loadRegistrations(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	tok, err := h.verifyToken(u, TypeWebAuthn, enabled, keysBinding(regs))
	if err != nil {
		return httpx.Internal(err)
	}
	body := webAuthnBody(enabled, regs, "twoFactorWebAuthn")
	body["userVerificationToken"] = tok
	return httpx.JSON(w, body)
}

func (h *handler) webAuthnChallenge(w http.ResponseWriter, r *http.Request) error {
	if h.wa2fa == nil {
		return errWebAuthnUnavailable
	}
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		UserVerificationToken string `json:"userVerificationToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	enabled, regs, err := h.loadRegistrations(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	if err := h.checkWebAuthnToken(u, req.UserVerificationToken, enabled, regs); err != nil {
		return err
	}
	wu := waUserFor(u, regs)
	// A security key used as a second factor: no resident key, no user
	// verification (the master password is the first factor). Existing
	// keys are excluded so the same key is not registered twice.
	creation, session, err := h.wa2fa.BeginRegistration(wu,
		webauthn.WithExclusions(webauthn.Credentials(wu.creds).CredentialDescriptors()),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementDiscouraged,
			UserVerification: protocol.VerificationDiscouraged,
		}))
	if err != nil {
		return httpx.Internal(err)
	}
	if err := h.storeChallenge(ctx, u.ID, typeWebAuthnRegisterChallenge, session); err != nil {
		return httpx.Internal(err)
	}
	opts, err := optionsJSON(creation.Response)
	if err != nil {
		return httpx.Internal(err)
	}
	delete(opts, "extensions")
	opts["status"], opts["errorMessage"] = "ok", ""
	return httpx.JSON(w, map[string]any{"options": opts, "object": "twoFactorWebAuthnChallenge"})
}

func (h *handler) storeChallenge(ctx context.Context, userID string, typ int, s *webauthn.SessionData) error {
	b, err := json.Marshal(storedChallenge{Session: *s, Issued: h.d.Now().Unix()})
	if err != nil {
		return err
	}
	return h.d.Store.UpsertTwoFactor(ctx, &model.TwoFactor{ID: crypto.NewUUID(), UserID: userID, Type: typ,
		Enabled: true, Data: string(b)})
}

// takeChallenge removes the pending challenge and returns its session, or
// false when there is none or it is too old.
func (h *handler) takeChallenge(ctx context.Context, userID string, typ int) (*webauthn.SessionData, bool, error) {
	tf, err := h.d.Store.TakeTwoFactor(ctx, userID, typ)
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var sc storedChallenge
	if err := json.Unmarshal([]byte(tf.Data), &sc); err != nil {
		return nil, false, nil //nolint:nilerr // an unreadable challenge counts as "no challenge", not a server error
	}
	if h.d.Now().Sub(time.Unix(sc.Issued, 0)) > challengeTTL {
		return nil, false, nil
	}
	sc.Session.Expires = time.Time{} // expiry enforced above with the injectable clock
	return &sc.Session, true, nil
}

func (h *handler) activateWebAuthn(w http.ResponseWriter, r *http.Request) error {
	if h.wa2fa == nil {
		return errWebAuthnUnavailable
	}
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		ID                    httpx.IntOrString `json:"id"`
		Name                  string            `json:"name"`
		DeviceResponse        json.RawMessage   `json:"deviceResponse"`
		UserVerificationToken string            `json:"userVerificationToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	enabled, regs, err := h.loadRegistrations(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	if err := h.checkWebAuthnToken(u, req.UserVerificationToken, enabled, regs); err != nil {
		return err
	}
	id := int(req.ID)
	name := strings.TrimSpace(req.Name)
	if id < 1 || id > maxWebAuthnKeys {
		return httpx.BadRequest("Invalid key id.")
	}
	if name == "" || utf8.RuneCountInString(name) > 50 {
		return httpx.BadRequest("The field Name must be a string with a maximum length of 50.")
	}
	fail := httpx.BadRequest("Unable to complete WebAuthn registration.")
	session, ok, err := h.takeChallenge(ctx, u.ID, typeWebAuthnRegisterChallenge)
	if err != nil {
		return httpx.Internal(err)
	}
	if !ok {
		return fail
	}
	parsed, err := parseAttestation(req.DeviceResponse)
	if err != nil {
		return fail.WithErr(err)
	}
	cred, err := h.wa2fa.CreateCredential(waUserFor(u, regs), *session, parsed)
	if err != nil {
		return fail.WithErr(err)
	}
	next := make([]waRegistration, 0, len(regs)+1)
	for i := range regs {
		reg := &regs[i]
		if bytes.Equal(reg.Credential.ID, cred.ID) {
			return fail
		}
		if reg.ID != id { // re-registering a slot replaces that key, as upstream's Key1..Key5
			next = append(next, regs[i])
		}
	}
	next = append(next, waRegistration{ID: id, Name: name, Credential: *cred})
	if err := h.saveRegistrations(ctx, h.d.Store, u.ID, next); err != nil {
		return httpx.Internal(err)
	}
	h.logEvent(ctx, eventUserUpdated2fa, u, deviceType(ctx))
	h.notifyAdded(ctx, u)
	return httpx.JSON(w, webAuthnBody(true, next, "twoFactorWebAuthnUpdate"))
}

func (h *handler) deleteWebAuthn(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		ID                    *httpx.IntOrString `json:"id"`
		UserVerificationToken string             `json:"userVerificationToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if req.ID == nil {
		return httpx.BadRequest("Unable to delete WebAuthn credential.")
	}
	id := int(*req.ID)
	regs, err := h.removeWebAuthn(r, req.UserVerificationToken, func(reg waRegistration) bool { return reg.ID == id })
	if err != nil {
		return err
	}
	return httpx.JSON(w, webAuthnBody(len(regs) > 0, regs, "twoFactorWebAuthnDelete"))
}

func (h *handler) deleteWebAuthnAll(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		UserVerificationToken string `json:"userVerificationToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if _, err := h.removeWebAuthn(r, req.UserVerificationToken, func(waRegistration) bool { return true }); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func (h *handler) removeWebAuthn(r *http.Request, tok string, drop func(waRegistration) bool) ([]waRegistration, error) {
	ctx := r.Context()
	u := auth.User(ctx)
	enabled, regs, err := h.loadRegistrations(ctx, u.ID)
	if err != nil {
		return nil, httpx.Internal(err)
	}
	if err := h.checkWebAuthnToken(u, tok, enabled, regs); err != nil {
		return nil, err
	}
	var keep []waRegistration
	for i := range regs {
		if !drop(regs[i]) {
			keep = append(keep, regs[i])
		}
	}
	if len(keep) == len(regs) {
		return nil, httpx.BadRequest("Unable to delete WebAuthn credential.")
	}
	if len(keep) == 0 {
		if _, err := h.d.Store.DeleteTwoFactor(ctx, u.ID, TypeWebAuthn); err != nil {
			return nil, httpx.Internal(err)
		}
		h.logEvent(ctx, eventUserDisabled2fa, u, deviceType(ctx))
	} else if err := h.saveRegistrations(ctx, h.d.Store, u.ID, keep); err != nil {
		return nil, httpx.Internal(err)
	}
	if err := h.afterRemoval(ctx, u, true); err != nil {
		return nil, err
	}
	return keep, nil
}

// webAuthnLoginOptions starts a 2FA assertion for the login prompt
// (TwoFactorProviders2["7"]). Upstream's U2F appid extension is not sent.
func (h *handler) webAuthnLoginOptions(ctx context.Context, u *model.User) (any, error) {
	_, regs, err := h.loadRegistrations(ctx, u.ID)
	if err != nil || len(regs) == 0 {
		return nil, err
	}
	assertion, session, err := h.wa2fa.BeginLogin(waUserFor(u, regs),
		webauthn.WithUserVerification(protocol.VerificationDiscouraged))
	if err != nil {
		return nil, err
	}
	if err := h.storeChallenge(ctx, u.ID, typeWebAuthnLoginChallenge, session); err != nil {
		return nil, err
	}
	opts, err := optionsJSON(assertion.Response)
	if err != nil {
		return nil, err
	}
	delete(opts, "extensions")
	return opts, nil
}

// verifyWebAuthnLogin checks a 2FA assertion against the pending login
// challenge (single use) and stores the new signature counter. An assertion
// whose counter did not increase is refused as a possible cloned key.
func (h *handler) verifyWebAuthnLogin(ctx context.Context, u *model.User, response string) (bool, error) {
	session, ok, err := h.takeChallenge(ctx, u.ID, typeWebAuthnLoginChallenge)
	if err != nil || !ok {
		return false, err
	}
	parsed, err := parseAssertion([]byte(response))
	if err != nil {
		return false, nil //nolint:nilerr // a malformed assertion is a failed verification, not a server error
	}
	_, regs, err := h.loadRegistrations(ctx, u.ID)
	if err != nil {
		return false, err
	}
	cred, err := h.wa2fa.ValidateLogin(waUserFor(u, regs), *session, parsed)
	if err != nil {
		h.d.Log.Info("webauthn 2fa assertion rejected", "user", u.ID, "err", err)
		return false, nil
	}
	if cred.Authenticator.CloneWarning {
		h.d.Log.Warn("webauthn signature counter did not increase", "user", u.ID)
		return false, nil
	}
	for i := range regs {
		if bytes.Equal(regs[i].Credential.ID, cred.ID) {
			regs[i].Credential = *cred
		}
	}
	return true, h.saveRegistrations(ctx, h.d.Store, u.ID, regs)
}
