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
	// Like upstream, verify-otp checks the code without using it up: the
	// client verifies first and then sends the same code with the action.
	if err := h.limitedOTP(ctx, u, req.OTP, false); err != nil {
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
	// The OTP stands in for the master password only for accounts without
	// one (upstream PasswordOrOtpData); for everyone else it would be a
	// weaker second way to authorise the action.
	if u.HasMasterPassword() {
		return httpx.BadRequest(msgVerifyFailed)
	}
	return p.h.limitedOTP(ctx, u, otp, true)
}

// limitedOTP runs checkProtectedOTP under the per-user limit. Every attempt
// takes its token up front: a "blocked?" check followed by charging only
// failures lets a parallel burst through before the first failure counts.
func (h *handler) limitedOTP(ctx context.Context, u *model.User, otp string, consume bool) error {
	if !h.d.Limits.TwoFactor.Allow("secret:" + u.ID) {
		return httpx.TooManyRequests()
	}
	err := h.checkProtectedOTP(ctx, u, otp, consume)
	if err == nil {
		h.d.Limits.TwoFactor.Refund("secret:" + u.ID)
	}
	return err
}

// checkProtectedOTP verifies (and with consume, uses up) the user's pending
// protected-action OTP.
//
// One attempt is spent BEFORE the comparison, by a compare-and-swap on the
// row: of any number of concurrent requests that read the same row only one
// can charge it and the others fail without comparing, so no burst can
// evaluate more guesses than the attempt limit.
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
	charged := p
	charged.Attempts++
	chargedData := charged.json()
	ok, err := h.d.Store.SwapTwoFactorData(ctx, u.ID, typeProtectedActions, tf.Data, chargedData)
	if err != nil {
		return httpx.Internal(err)
	}
	if !ok {
		return invalid // lost the race for this attempt
	}
	if !crypto.CodeMatches(h.d.CodeKey, crypto.PurposeProtectedAction, strings.TrimSpace(otp), p.TokenHash) {
		return invalid
	}
	if !consume {
		// A correct check gives its attempt back (only if nothing changed).
		if _, err := h.d.Store.SwapTwoFactorData(ctx, u.ID, typeProtectedActions, chargedData, p.json()); err != nil {
			return httpx.Internal(err)
		}
		return nil
	}
	used := protectedData{TokenSent: p.TokenSent, Attempts: h.s.emailAttempts}
	ok, err = h.d.Store.SwapTwoFactorData(ctx, u.ID, typeProtectedActions, chargedData, used.json())
	if err != nil {
		return httpx.Internal(err)
	}
	if !ok {
		return invalid // a concurrent request charged or used the code
	}
	if _, err := h.d.Store.DeleteTwoFactor(ctx, u.ID, typeProtectedActions); err != nil {
		return httpx.Internal(err)
	}
	return nil
}
