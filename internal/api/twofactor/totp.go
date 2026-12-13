package twofactor

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP authenticators use HMAC-SHA1
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// TOTP parameters used by every authenticator app clients set up: SHA-1,
// 30 second steps, 6 digits (RFC 6238 defaults).
const (
	totpPeriod = 30
	totpDigits = 6
	totpKeyLen = 20
)

// hotp computes an RFC 4226 HOTP value with HMAC-SHA1.
func hotp(key []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := uint64(sum[off]&0x7f)<<24 | uint64(sum[off+1])<<16 | uint64(sum[off+2])<<8 | uint64(sum[off+3])
	mod := uint64(1)
	for range digits {
		mod *= 10
	}
	out := make([]byte, digits)
	v := bin % mod
	for i := digits - 1; i >= 0; i-- {
		out[i] = byte('0' + v%10)
		v /= 10
	}
	return string(out)
}

// totpStep returns the RFC 6238 time step of t.
func totpStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// decodeTOTPKey decodes a base32 secret (case-insensitive, padding and
// spaces optional) and requires the 20-byte length clients generate.
func decodeTOTPKey(key string) ([]byte, bool) {
	k := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(key), " ", ""))
	k = strings.TrimRight(k, "=")
	if k == "" || len(k) > 64 {
		return nil, false
	}
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(k)
	if err != nil || len(b) != totpKeyLen {
		return nil, false
	}
	return b, true
}

// matchTOTP returns the time step whose code equals code, within ±steps of
// now. Every candidate is compared in constant time and the loop does not
// stop early, so timing does not reveal which step matched.
func matchTOTP(key []byte, code string, now time.Time, steps int64) (int64, bool) {
	if len(code) != totpDigits {
		return 0, false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	cur := totpStep(now)
	var found int64
	ok := false
	for s := -steps; s <= steps; s++ {
		step := cur + s
		if step < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(hotp(key, uint64(step), totpDigits)), []byte(code)) == 1 && !ok {
			found, ok = step, true
		}
	}
	return found, ok
}

// verifyTOTP checks a login code against the user's authenticator and
// consumes its time step: the stored last_used step only moves forward,
// atomically, so a code (or any older one) cannot be used twice.
func (h *handler) verifyTOTP(ctx context.Context, tf *model.TwoFactor, code string) (bool, error) {
	secret, err := openSecret(h.d.CodeKey, tf)
	if err != nil {
		return false, err
	}
	key, ok := decodeTOTPKey(secret)
	if !ok {
		return false, errors.New("stored TOTP key is invalid")
	}
	step, ok := matchTOTP(key, strings.TrimSpace(code), h.d.Now(), h.s.totpSteps)
	if !ok || step <= tf.LastUsed {
		return false, nil
	}
	return h.d.Store.AdvanceTwoFactorLastUsed(ctx, tf.UserID, TypeAuthenticator, step)
}

func newTOTPKey() string {
	return base32.StdEncoding.EncodeToString(crypto.RandomBytes(totpKeyLen))
}

func authenticatorBody(enabled bool, key, object string) map[string]any {
	// Current clients read the nested object, older ones the flat fields.
	return map[string]any{
		"authenticator": map[string]any{"enabled": enabled, "key": key},
		"enabled":       enabled,
		"key":           key,
		"object":        object,
	}
}

func (h *handler) getAuthenticator(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var sd secretData
	if err := h.decode(w, r, &sd); err != nil {
		return err
	}
	if err := h.verifySecret(ctx, u, sd); err != nil {
		return err
	}
	enabled, key := false, newTOTPKey()
	tf, err := h.d.Store.GetTwoFactor(ctx, u.ID, TypeAuthenticator)
	switch {
	case err == nil:
		// A key that does not decrypt (code.key replaced) is not shown; the
		// user gets a new one to set up again, or turns the method off.
		enabled = tf.Enabled
		if s, err := openSecret(h.d.CodeKey, tf); err == nil {
			key = s
		}
	case !errors.Is(err, store.ErrNotFound):
		return httpx.Internal(err)
	}
	tok, err := h.verifyToken(u, TypeAuthenticator, enabled, key)
	if err != nil {
		return httpx.Internal(err)
	}
	body := authenticatorBody(enabled, key, "twoFactorAuthenticator")
	body["userVerificationToken"] = tok
	return httpx.JSON(w, body)
}

func (h *handler) activateAuthenticator(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		Key                   string               `json:"key"`
		Token                 httpx.NumberOrString `json:"token"`
		UserVerificationToken string               `json:"userVerificationToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	c, err := h.checkVerifyToken(u, req.UserVerificationToken, TypeAuthenticator)
	if err != nil {
		return err
	}
	// The key must be the one this server handed out with the token, so a
	// client cannot choose its own (weak or shared) secret.
	if !crypto.ConstantTimeEqual(c.Binding, req.Key) {
		return httpx.BadRequest(msgVerifyFailed)
	}
	keyBytes, ok := decodeTOTPKey(req.Key)
	if !ok {
		return httpx.BadRequest("Invalid TOTP secret.")
	}
	// Charged before the comparison, given back only when the code was right.
	limKey := "2fa:" + u.ID
	if !h.d.Limits.TwoFactor.Allow(limKey) {
		return httpx.TooManyRequests()
	}
	step, ok := matchTOTP(keyBytes, strings.TrimSpace(string(req.Token)), h.d.Now(), h.s.totpSteps)
	if !ok {
		return httpx.BadRequest("Invalid token.")
	}
	key := strings.ToUpper(req.Key)
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		old, err := tx.GetTwoFactor(ctx, u.ID, TypeAuthenticator)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if old != nil && old.LastUsed >= step {
			if prev, err := openSecret(h.d.CodeKey, old); err == nil && prev == key {
				return errReplay
			}
		}
		return tx.UpsertTwoFactor(ctx, &model.TwoFactor{ID: crypto.NewUUID(), UserID: u.ID, Type: TypeAuthenticator,
			Enabled: true, Data: sealSecret(h.d.CodeKey, u.ID, TypeAuthenticator, key), LastUsed: step})
	})
	if errors.Is(err, errReplay) {
		return httpx.BadRequest("Invalid token.")
	}
	if err != nil {
		return httpx.Internal(err)
	}
	h.d.Limits.TwoFactor.Refund(limKey)
	h.logEvent(ctx, eventUserUpdated2fa, u, deviceType(ctx))
	h.notifyAdded(ctx, u)
	return httpx.JSON(w, authenticatorBody(true, key, "twoFactorAuthenticatorUpdate"))
}

var errReplay = errors.New("code already used")

func (h *handler) disableAuthenticator(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		Key                   string `json:"key"`
		UserVerificationToken string `json:"userVerificationToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	c, err := h.checkVerifyToken(u, req.UserVerificationToken, TypeAuthenticator)
	if err != nil {
		return err
	}
	if !crypto.ConstantTimeEqual(c.Binding, req.Key) {
		return httpx.BadRequest(msgVerifyFailed)
	}
	removed := false
	tf, err := h.d.Store.GetTwoFactor(ctx, u.ID, TypeAuthenticator)
	switch {
	case err == nil:
		// A stored key that does not decrypt cannot be compared: the token,
		// issued after the master password check for the enrolled method,
		// is enough to remove it.
		stored, err := openSecret(h.d.CodeKey, tf)
		switch {
		case errors.Is(err, errSecretUnreadable):
			if !c.Enabled {
				return httpx.BadRequest(msgVerifyFailed)
			}
		case !crypto.ConstantTimeEqual(stored, strings.ToUpper(req.Key)):
			return httpx.BadRequest("TOTP key does not match the recorded value, cannot deactivate.")
		}
		if _, err := h.d.Store.DeleteTwoFactor(ctx, u.ID, TypeAuthenticator); err != nil {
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
