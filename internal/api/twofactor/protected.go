package twofactor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Protected-action OTP: a code mailed to the account address that verifies
// the user for sensitive actions (vault export, 2FA setup, passkeys) where
// clients cannot ask for a master password. Stored hashed in a twofactor row
// of type 2000; one pending code per user.

const otpResendDelay = 30 * time.Second

type protectedData struct {
	TokenHash string `json:"tokenHash"`
	TokenSent int64  `json:"tokenSent"`
	Attempts  int    `json:"attempts"`
}

func (p protectedData) json() string {
	b, _ := json.Marshal(p)
	return string(b)
}

var errMailOff = httpx.BadRequest("Email is disabled for this server. Either enable email or login using your master password instead of login via device.")

func (h *handler) requestOTP(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	if !h.s.emailEnabled {
		return errMailOff
	}
	now := h.d.Now()
	old, err := h.d.Store.GetTwoFactor(ctx, u.ID, typeProtectedActions)
	switch {
	case err == nil:
		var p protectedData
		if json.Unmarshal([]byte(old.Data), &p) == nil {
			if el := now.Sub(time.Unix(p.TokenSent, 0)); el < otpResendDelay {
				return httpx.BadRequest(fmt.Sprintf("Please wait %d seconds before requesting another code.",
					int((otpResendDelay-el).Seconds())+1))
			}
		}
	case !errors.Is(err, store.ErrNotFound):
		return httpx.Internal(err)
	}
	if !h.d.Limits.TwoFactor.Allow("mail:" + u.ID) {
		return httpx.TooManyRequests()
	}
	code := crypto.RandomDigits(h.s.emailTokenSize)
	tf := &model.TwoFactor{ID: crypto.NewUUID(), UserID: u.ID, Type: typeProtectedActions, Enabled: true,
		Data: protectedData{TokenHash: crypto.HashCode(h.d.CodeKey, crypto.PurposeProtectedAction, code), TokenSent: now.Unix()}.json()}
	if err := h.d.Store.UpsertTwoFactor(ctx, tf); err != nil {
		return httpx.Internal(err)
	}
	if err := h.d.Mailer.SendProtectedActionToken(ctx, u.Email, code); err != nil {
		return httpx.Internal(err)
	}
	return httpx.NoContent(w)
}

func (h *handler) verifyOTP(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	if !h.s.emailEnabled {
		return errMailOff
	}
	var req struct {
		OTP string `json:"otp"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	key := "secret:" + u.ID
	if h.d.Limits.TwoFactor.Blocked(key) {
		return httpx.TooManyRequests()
	}
	if err := h.checkProtectedOTP(ctx, u, req.OTP, true); err != nil {
		h.d.Limits.TwoFactor.Allow(key)
		return err
	}
	return httpx.NoContent(w)
}

// protectedAction implements app.ProtectedActionVerifier for
// accounts.CheckSecret (accounts cannot import twofactor).
type protectedAction struct{ h *handler }

func (p protectedAction) VerifyOTP(ctx context.Context, u *model.User, otp string) error {
	if !p.h.s.emailEnabled {
		return errMailOff
	}
	key := "secret:" + u.ID
	if p.h.d.Limits.TwoFactor.Blocked(key) {
		return httpx.TooManyRequests()
	}
	if err := p.h.checkProtectedOTP(ctx, u, otp, true); err != nil {
		p.h.d.Limits.TwoFactor.Allow(key)
		return err
	}
	return nil
}

// checkProtectedOTP verifies (and with consume, uses up) the user's pending
// protected-action OTP.
func (h *handler) checkProtectedOTP(ctx context.Context, u *model.User, otp string, consume bool) error {
	invalid := httpx.BadRequest("Token is invalid.")
	expired := httpx.BadRequest("Token has expired.")
	tf, err := h.d.Store.GetTwoFactor(ctx, u.ID, typeProtectedActions)
	if errors.Is(err, store.ErrNotFound) {
		return httpx.BadRequest("Protected action token not found, try sending the code again or restart the process.")
	}
	if err != nil {
		return httpx.Internal(err)
	}
	var p protectedData
	if err := json.Unmarshal([]byte(tf.Data), &p); err != nil || p.TokenHash == "" {
		return expired
	}
	if p.Attempts >= h.s.emailAttempts {
		return expired
	}
	if h.d.Now().Sub(time.Unix(p.TokenSent, 0)) > h.s.emailExpiry {
		if _, err := h.d.Store.DeleteTwoFactor(ctx, u.ID, typeProtectedActions); err != nil {
			return httpx.Internal(err)
		}
		return expired
	}
	if !crypto.CodeMatches(h.d.CodeKey, crypto.PurposeProtectedAction, strings.TrimSpace(otp), p.TokenHash) {
		next := p
		next.Attempts++
		if _, err := h.d.Store.SwapTwoFactorData(ctx, u.ID, typeProtectedActions, tf.Data, next.json()); err != nil {
			return httpx.Internal(err)
		}
		return invalid
	}
	if consume {
		used := protectedData{TokenSent: p.TokenSent, Attempts: h.s.emailAttempts}
		ok, err := h.d.Store.SwapTwoFactorData(ctx, u.ID, typeProtectedActions, tf.Data, used.json())
		if err != nil {
			return httpx.Internal(err)
		}
		if !ok {
			return invalid
		}
		if _, err := h.d.Store.DeleteTwoFactor(ctx, u.ID, typeProtectedActions); err != nil {
			return httpx.Internal(err)
		}
	}
	return nil
}
