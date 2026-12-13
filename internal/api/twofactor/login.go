package twofactor

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
)

// compareHook is called right before a second factor is compared. Tests set
// it (export_attempts_test.go) to count and hold comparisons; nil in production.
var compareHook atomic.Pointer[func()]

// provider implements app.TwoFactor.
type provider struct{ h *handler }

var _ app.TwoFactor = (*provider)(nil)

// rememberClaims are carried by the "remember this device" token. The token
// is returned to the client; identity stores its hash on the device. It is
// a signed JWT as well, so it expires after TwoFactorRememberLifetime and is
// bound to the device and user.
type rememberClaims struct {
	auth.Base
	UserID string `json:"user"`
}

func (p *provider) Enabled(ctx context.Context, userID string) (bool, error) {
	n, err := p.h.d.Store.CountTwoFactors(ctx, userID)
	return n > 0, err
}

// msgSecretUnreadable answers a login with a method whose stored secret no
// longer decrypts (the server's code.key was replaced).
const msgSecretUnreadable = "This two-step login method can no longer be used on this server. " +
	"Log in with your recovery code or another method, then set it up again."

func invalidToken() *httpx.Error {
	return httpx.IdentityError(http.StatusBadRequest, "invalid_grant", msgTokenInvalid)
}

// Login runs the 2FA step of a password (or auth request) login.
func (p *provider) Login(ctx context.Context, in app.TwoFactorLogin) (app.TwoFactorResult, error) {
	h := p.h
	d := h.d
	u, dev := in.User, in.Device
	tfs, err := d.Store.ListTwoFactors(ctx, u.ID)
	if err != nil {
		return app.TwoFactorResult{}, httpx.Internal(err)
	}
	var providers []int
	byType := map[int]*model.TwoFactor{}
	for _, t := range tfs {
		if t.Enabled && h.usableRow(t) {
			providers = append(providers, t.Type)
			byType[t.Type] = t
		}
	}
	if len(tfs) == 0 {
		return app.TwoFactorResult{}, h.enforcePolicy(ctx, u, false, dev.Type, in.IP)
	}
	// The recovery code works whatever state the providers are in (Duo
	// keys removed, a secret that no longer decrypts): it depends on none of
	// them.
	recovering := in.Provider != nil && *in.Provider == TypeRecoveryCode && in.Token != ""
	if len(providers) == 0 && !recovering {
		return app.TwoFactorResult{}, httpx.IdentityError(http.StatusBadRequest, "invalid_grant",
			"No enabled and usable two factor providers are available for this account")
	}

	if h.s.incompleteAfter > 0 && h.s.emailEnabled {
		err := d.Store.MarkTwoFactorIncomplete(ctx, &model.TwoFactorIncomplete{UserID: u.ID, DeviceID: dev.ID,
			DeviceName: dev.Name, DeviceType: dev.Type, LoginTime: d.Now(), IPAddress: in.IP.String()})
		if err != nil {
			return app.TwoFactorResult{}, httpx.Internal(err)
		}
	}

	selected := TypeRecoveryCode
	if len(providers) > 0 {
		selected = providers[0]
	}
	if in.Provider != nil {
		selected = *in.Provider
	}
	required := func() error { return h.twoFactorRequired(ctx, u, providers, in) }
	if selected != TypeRemember && selected != TypeRecoveryCode && !slices.Contains(providers, selected) {
		return app.TwoFactorResult{}, required()
	}
	if in.Token == "" {
		return app.TwoFactorResult{}, required()
	}

	if selected == TypeRemember {
		if !h.checkRemember(in) {
			if !in.DeviceIsNew && dev.TwoFactorRemember != nil {
				if err := d.Store.SetTwoFactorRemember(ctx, dev.ID, u.ID, nil); err != nil {
					return app.TwoFactorResult{}, httpx.Internal(err)
				}
			}
			return app.TwoFactorResult{}, required()
		}
		return h.loginDone(ctx, in)
	}

	// Every comparison is paid for BEFORE it happens, never after a failure:
	// parallel guesses would otherwise all pass a "blocked?" test before the
	// first failure is counted. A correct code gives the charge back. The
	// per-user and per-IP buckets are charged first (in memory, so a flood
	// never reaches the database), then the persistent lockout, a guarded
	// UPDATE that counts the guess and refuses it once the threshold is spent.
	userKey := "2fa:" + u.ID
	ipKey := httpx.IPKey(in.IP)
	tooMany := func() error {
		return httpx.IdentityError(http.StatusTooManyRequests, "invalid_request", "Too many requests, try again later.")
	}
	if !d.Limits.TwoFactor.Allow(userKey) {
		return app.TwoFactorResult{}, tooMany()
	}
	if !d.Limits.TwoFactor.Allow(ipKey) {
		d.Limits.TwoFactor.Refund(userKey)
		return app.TwoFactorResult{}, tooMany()
	}
	refund := func() {
		d.Limits.TwoFactor.Refund(userKey)
		d.Limits.TwoFactor.Refund(ipKey)
	}
	// Persistent lockout on top of the in-memory limit: the budget of
	// guesses is no longer flat over time (WARDEND_TWO_FACTOR_LOCKOUT_THRESHOLD failures lock
	// for the base duration, doubling up to the cap). This step is only
	// reached after the master password (or an approved auth request)
	// checked out, so nobody without it can lock a user out. A recovery
	// code (160 bits, not guessable) is not counted and still works while
	// locked.
	if selected != TypeRecoveryCode {
		now := d.Now()
		allowed, err := d.Store.BeginTwoFactorAttempt(ctx, u.ID, now, h.s.lockoutThreshold)
		if err != nil {
			refund()
			return app.TwoFactorResult{}, httpx.Internal(err)
		}
		if !allowed {
			// A refused attempt did not compare anything; do not let it use
			// up the budget of the owner who is locked out anyway.
			refund()
			if err := h.lockIfExhausted(ctx, u, in); err != nil {
				return app.TwoFactorResult{}, err
			}
			return app.TwoFactorResult{}, httpx.IdentityError(http.StatusTooManyRequests, "invalid_request",
				"Too many failed two-step login attempts, try again later.")
		}
	}
	if hk := compareHook.Load(); hk != nil {
		(*hk)()
	}
	var ok bool
	switch selected {
	case TypeAuthenticator:
		ok, err = h.verifyTOTP(ctx, byType[TypeAuthenticator], in.Token)
	case TypeEmail:
		ok, err = h.consumeEmailCode(ctx, byType[TypeEmail], in.Device.ID, in.Token)
	case TypeDuo:
		ok, err = h.verifyDuoLogin(ctx, in, byType[TypeDuo])
	case TypeWebAuthn:
		ok, err = h.verifyWebAuthnLogin(ctx, u, in.Token)
	case TypeYubiKey:
		ok, err = h.verifyYubiKeyLogin(ctx, byType[TypeYubiKey], in.Token)
	case TypeRecoveryCode:
		ok = u.TOTPRecover != nil && crypto.TokenMatchesHash(normalizeRecoveryCode(in.Token), *u.TOTPRecover)
		if ok {
			if rerr := h.recoverUser(ctx, u, dev.Type); rerr != nil {
				return app.TwoFactorResult{}, invalidToken().WithErr(rerr)
			}
		}
	default:
		return app.TwoFactorResult{}, httpx.IdentityError(http.StatusBadRequest, "invalid_grant", "Invalid two factor provider")
	}
	if err != nil {
		// The provider failed (an outage, a bad stored key): no code was
		// judged, so the attempt is not held against the user. A secret that
		// no longer decrypts keeps the method enrolled; the user is told to
		// use another one.
		refund()
		if selected != TypeRecoveryCode {
			if rerr := d.Store.RefundTwoFactorAttempt(ctx, u.ID); rerr != nil {
				d.Log.Error("refunding 2FA attempt", "err", rerr)
			}
		}
		if errors.Is(err, errSecretUnreadable) {
			d.Log.Warn("2fa login: stored secret does not decrypt with the code key", "user", u.ID, "provider", selected)
			return app.TwoFactorResult{}, httpx.IdentityError(http.StatusBadRequest, "invalid_grant", msgSecretUnreadable)
		}
		return app.TwoFactorResult{}, httpx.Internal(err)
	}
	if !ok {
		h.logEvent(ctx, eventUserFailedLogIn2fa, u, dev.Type)
		d.Log.Info("2fa login failed", "user", u.ID, "provider", selected, "ip", in.IP.String())
		if selected != TypeRecoveryCode {
			if err := h.lockIfExhausted(ctx, u, in); err != nil {
				return app.TwoFactorResult{}, err
			}
		}
		return app.TwoFactorResult{}, invalidToken()
	}
	refund()
	return h.loginDone(ctx, in)
}

// lockIfExhausted starts the persistent lockout when the guesses of the user
// are spent and mails the user once, by whichever request starts it.
func (h *handler) lockIfExhausted(ctx context.Context, u *model.User, in app.TwoFactorLogin) error {
	d := h.d
	now := d.Now()
	until, err := d.Store.LockTwoFactorIfExhausted(ctx, u.ID, now, h.s.lockoutThreshold, h.s.lockoutBase, h.s.lockoutMax)
	if err != nil {
		return httpx.Internal(err)
	}
	if until != nil {
		d.Log.Warn("two-step login locked after repeated failures", "user", u.ID, "until", until.UTC(), "ip", in.IP.String())
		if err := d.Mailer.SendTwoFactorLockout(ctx, u.Email, in.IP.String(), now, *until); err != nil {
			d.Log.Error("sending 2FA lockout mail", "err", err)
		}
	}
	return nil
}

// Persistent 2FA lockout: every WARDEND_TWO_FACTOR_LOCKOUT_THRESHOLD wrong
// second factors lock two-step login for the base duration, doubled per
// further lockout, at most the cap; a successful two-step login resets it.

func (h *handler) loginDone(ctx context.Context, in app.TwoFactorLogin) (app.TwoFactorResult, error) {
	if err := h.d.Store.DeleteTwoFactorIncomplete(ctx, in.User.ID, in.Device.ID); err != nil {
		return app.TwoFactorResult{}, httpx.Internal(err)
	}
	if err := h.d.Store.ResetTwoFactorFailures(ctx, in.User.ID); err != nil {
		return app.TwoFactorResult{}, httpx.Internal(err)
	}
	if !in.Remember || h.d.Config.Disable2FARemember {
		return app.TwoFactorResult{}, nil
	}
	c := &rememberClaims{UserID: in.User.ID}
	c.Subject = in.Device.ID
	c.ID = crypto.NewUUID() // every remember token is distinct
	tok, err := h.d.Auth.Sign(auth.KindTwoFactorRemember, c, h.d.Config.TwoFactorRememberLifetime)
	if err != nil {
		return app.TwoFactorResult{}, httpx.Internal(err)
	}
	return app.TwoFactorResult{RememberToken: tok}, nil
}

// checkRemember accepts a remember token only on the device it was stored
// for (hash compare, constant time) and only while its signature, device,
// user and expiry check out.
func (h *handler) checkRemember(in app.TwoFactorLogin) bool {
	if h.d.Config.Disable2FARemember || in.DeviceIsNew || in.Device.TwoFactorRemember == nil {
		return false
	}
	if !crypto.TokenMatchesHash(in.Token, *in.Device.TwoFactorRemember) {
		return false
	}
	c := &rememberClaims{}
	if err := h.d.Auth.Verify(auth.KindTwoFactorRemember, in.Token, c); err != nil {
		return false
	}
	return crypto.ConstantTimeEqual(c.Subject, in.Device.ID) && crypto.ConstantTimeEqual(c.UserID, in.User.ID)
}

// twoFactorRequired builds the "Two factor required." answer with the data
// each provider needs on the prompt.
func (h *handler) twoFactorRequired(ctx context.Context, u *model.User, providers []int, in app.TwoFactorLogin) error {
	p2 := map[string]any{}
	for _, t := range providers {
		key := itoa(t)
		p2[key] = nil
		switch t {
		case TypeDuo:
			prompt, err := h.duoPrompt(ctx, in)
			if err != nil && len(providers) == 1 {
				return httpx.Internal(err)
			}
			if err != nil {
				// Duo unreachable or misconfigured: offer the other
				// providers instead of failing the whole login.
				h.d.Log.Error("duo prompt failed", "user", u.ID, "err", err)
				delete(p2, key)
				providers = slices.DeleteFunc(slices.Clone(providers), func(p int) bool { return p == TypeDuo })
				continue
			}
			p2[key] = prompt
		case TypeWebAuthn:
			opts, err := h.webAuthnLoginOptions(ctx, u)
			if err != nil {
				return httpx.Internal(err)
			}
			p2[key] = opts
		case TypeEmail:
			tf, err := h.d.Store.GetTwoFactor(ctx, u.ID, TypeEmail)
			if err != nil {
				return httpx.Internal(err)
			}
			ed, err := parseEmailData(tf.Data)
			if err != nil {
				return httpx.Internal(err)
			}
			p2[key] = map[string]any{"Email": obscureEmail(ed.Email)}
		case TypeYubiKey:
			prompt, err := h.yubiKeyPrompt(ctx, u.ID)
			if err != nil {
				return httpx.Internal(err)
			}
			p2[key] = prompt
		}
	}
	return &app.TwoFactorRequiredError{Providers: providers, Providers2: p2}
}

// ---- incomplete 2FA logins ----

// notifyIncomplete mails users whose password was used but whose login did
// not complete 2FA within the time limit (someone may know the password).
func (h *handler) notifyIncomplete(ctx context.Context) error {
	if h.s.incompleteAfter <= 0 || !h.s.emailEnabled {
		return nil
	}
	rows, err := h.d.Store.ListTwoFactorIncompleteBefore(ctx, h.d.Now().Add(-h.s.incompleteAfter))
	if err != nil {
		return err
	}
	for _, x := range rows {
		u, err := h.d.Store.GetUser(ctx, x.UserID)
		if err != nil {
			h.d.Log.Error("incomplete 2FA: loading user", "err", err)
			continue
		}
		if err := h.d.Mailer.SendIncompleteTwoFactorLogin(ctx, u.Email, x.IPAddress, x.LoginTime, x.DeviceName, x.DeviceType); err != nil {
			h.d.Log.Error("sending incomplete 2FA mail", "err", err)
			continue
		}
		if err := h.d.Store.DeleteTwoFactorIncomplete(ctx, x.UserID, x.DeviceID); err != nil {
			return err
		}
	}
	return nil
}

// NotifyIncompleteLogins runs one pass of the incomplete-2FA notification
// job (scheduled every minute by Register); exported for tests.
func NotifyIncompleteLogins(ctx context.Context, d *app.Deps) error {
	h, err := newHandler(d)
	if err != nil {
		return err
	}
	return h.notifyIncomplete(ctx)
}
