package sso

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/api/identity"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

func invalidGrant(msg string) *httpx.Error {
	return httpx.IdentityError(http.StatusBadRequest, "invalid_grant", msg)
}

// msgLoginFailed is the one answer for every refused SSO login: which check
// failed (an account conflict, an unverified address, a provider error) is
// logged, not told to whoever holds the code.
const msgLoginFailed = "Single sign-on failed. Contact your administrator."

// grant is grant_type=authorization_code on /identity/connect/token.
func (h *handler) grant(w http.ResponseWriter, r *http.Request, f httpx.Form) error {
	if !h.enabled() {
		return invalidGrant("SSO sign-in is not available")
	}
	ctx := r.Context()
	d := h.d
	ip, _ := httpx.ClientIP(ctx)
	// Charged before anything is checked, like every other login.
	if !d.Limits.Login.Allow(httpx.IPKey(ip)) {
		return httpx.IdentityError(http.StatusTooManyRequests, "invalid_request", "Too many requests, try again later.")
	}
	for _, n := range []string{"client_id", "code", "code_verifier", "device_identifier", "device_name", "device_type"} {
		if _, ok := f.Lookup(n); !ok {
			return httpx.IdentityError(http.StatusBadRequest, "invalid_request", n+" cannot be blank")
		}
	}
	if s, ok := f.Lookup("scope"); ok && s != auth.ScopePassword {
		return httpx.IdentityError(http.StatusBadRequest, "invalid_request", "Scope not supported")
	}
	code := f.Get("code")
	codeHash := crypto.HashToken(code)
	a, err := d.Store.GetSSOAuthByCode(ctx, codeHash, d.Now().Add(-authLifetime))
	if errors.Is(err, store.ErrNotFound) {
		if err := h.codeReused(ctx, codeHash, f); err != nil {
			return httpx.Internal(err)
		}
		d.Log.Info("sso grant refused: unknown, expired or used code", "ip", ip.String())
		return invalidGrant("Invalid code")
	}
	if err != nil {
		return httpx.Internal(err)
	}
	// The code is bound to the client that started the login and to its
	// PKCE challenge: a code intercepted on its way to the client (another
	// app claiming the custom scheme, a leaked URL) is useless without the
	// verifier only that client holds.
	if !clientMatches(f, a.ClientID, a.RedirectURI, a.ClientChallenge) {
		d.Log.Warn("sso grant refused: client, redirect uri or code verifier mismatch", "ip", ip.String())
		return invalidGrant("Invalid code")
	}
	id := &identityInfo{issuer: a.Issuer, subject: a.Subject, email: a.Email, verified: a.EmailVerified, name: a.Name}
	res, err := h.resolve(ctx, id)
	if err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			return he
		}
		return httpx.Internal(err)
	}
	if res.refused != "" {
		d.Log.Warn("sso login refused: "+res.refused, "issuer", httpx.LogSafe(id.issuer), "ip", ip.String())
		_, _ = d.Store.TakeSSOAuth(ctx, codeHash, d.Now())
		return invalidGrant(msgLoginFailed)
	}

	var u *model.User
	var dev *model.Device
	isNewDevice := false
	twoFactorToken := ""
	if res.user != nil {
		u = res.user
		if !u.Enabled {
			return invalidGrant("This user has been disabled")
		}
		if err := identity.CheckClientVersion(u, r, f); err != nil {
			return err
		}
		if dev, isNewDevice, err = identity.LookupDevice(ctx, d, u, f); err != nil {
			return err
		}
		// wardend's own two-step login applies after the provider, as
		// vaultwarden. The client sends the same code and verifier again with
		// the second factor, so the code stays valid until the login is done.
		prov := (*int)(nil)
		if s, ok := f.Lookup("two_factor_provider"); ok {
			if p, err := strconv.Atoi(s); err == nil {
				prov = &p
			}
		}
		tf, err := d.Hooks.TwoFactor().Login(ctx, app.TwoFactorLogin{
			User: u, Device: dev, DeviceIsNew: isNewDevice, Provider: prov,
			Token:    strings.TrimSpace(f.Get("two_factor_token")),
			Remember: f.Get("two_factor_remember") == "1",
			ClientID: f.Get("client_id"), DeviceIdentifier: dev.ID, IP: ip,
		})
		if err != nil {
			var tfr *app.TwoFactorRequiredError
			if errors.As(err, &tfr) {
				return identity.TwoFactorRequired(ctx, d, u, tfr, h.email2FASession(u, dev))
			}
			return err
		}
		twoFactorToken = tf.RememberToken
	}

	// The login is redeemed once: two requests with the same code cannot
	// both get tokens.
	if ok, err := d.Store.TakeSSOAuth(ctx, codeHash, d.Now()); err != nil {
		return httpx.Internal(err)
	} else if !ok {
		return invalidGrant("Invalid code")
	}
	if u, err = h.commit(ctx, id, res); err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			return he
		}
		return httpx.Internal(err)
	}
	if dev == nil {
		// A new account has no 2FA yet.
		if err := identity.CheckClientVersion(u, r, f); err != nil {
			return err
		}
		if dev, isNewDevice, err = identity.LookupDevice(ctx, d, u, f); err != nil {
			return err
		}
	}
	// Recorded before any token exists, so a second presentation of the
	// code can always find the session it would end.
	if err := d.Store.SetSSOAuthDevice(ctx, codeHash, dev.ID, u.ID); err != nil {
		return httpx.Internal(err)
	}
	if err := identity.CompleteLogin(w, r, d, identity.LoginParams{
		User: u, Device: dev, DeviceIsNew: isNewDevice, Method: auth.MethodSSO,
		ClientID: f.Get("client_id"), TwoFactorToken: twoFactorToken, IssueRefresh: true,
	}); err != nil {
		return err
	}
	h.storeSession(ctx, a, u, dev)
	if res.user != nil && res.user.Email != id.email {
		// As vaultwarden: the account keeps its address; the operator sees it.
		d.Log.Info("sso: the provider's email differs from the account's", "user", u.ID)
	}
	return nil
}

// clientMatches reports whether the grant request comes from the client a
// code was issued to: same client id, same redirect URI when it sends one,
// and the PKCE verifier of the challenge it started the login with.
func clientMatches(f httpx.Form, clientID, redirectURI, challenge string) bool {
	return f.Get("client_id") == clientID &&
		(!f.Has("redirect_uri") || f.Get("redirect_uri") == redirectURI) &&
		crypto.ConstantTimeEqual(pkceS256(f.Get("code_verifier")), challenge)
}

// codeReused handles a code that is not redeemable: when it was redeemed
// already and the request carries its client binding and PKCE verifier, the
// session the first redemption opened ends (RFC 6749 section 4.1.2, OAuth
// security BCP): two holders of the code and verifier exist, and the
// server cannot tell which one is the user. Only that device is logged out.
// A request without the verifier could never have obtained tokens with the
// code, so it ends nothing.
func (h *handler) codeReused(ctx context.Context, codeHash string, f httpx.Form) error {
	d := h.d
	red, err := d.Store.GetRedeemedSSOAuth(ctx, codeHash, d.Now().Add(-authLifetime))
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if red.DeviceID == "" || !clientMatches(f, red.ClientID, red.RedirectURI, red.ClientChallenge) {
		return nil
	}
	if err := identity.EndDeviceSession(ctx, d, red.DeviceID, red.UserID); err != nil {
		return err
	}
	d.Log.Warn("sso code presented again after its redemption, device session ended", "user", red.UserID,
		"device", red.DeviceID, "ip", httpx.ClientIPString(ctx))
	return nil
}

// email2FASession lets the client ask for the email 2FA code of this login
// (it has no master password hash to prove the first factor with).
func (h *handler) email2FASession(u *model.User, dev *model.Device) map[string]any {
	c := &auth.SSOEmail2FAClaims{Device: dev.ID}
	c.Subject = u.ID
	tok, err := h.d.Auth.Sign(auth.KindSSOEmail2FA, c, 5*time.Minute)
	if err != nil {
		return nil
	}
	return map[string]any{"SsoEmail2faSessionToken": tok, "Email": u.Email}
}

// storeSession keeps the provider tokens of a device for
// WARDEND_SSO_AUTH_ONLY_NOT_SESSION=false. A failure only shortens the
// session: the refresh refuses a device without one.
func (h *handler) storeSession(ctx context.Context, a *model.SSOAuth, u *model.User, dev *model.Device) {
	d := h.d
	if d.Config.SSO.AuthOnlyNotSession {
		return
	}
	from := []byte("provider|" + a.StateHash)
	to := sessionAAD(dev.ID, u.ID)
	reseal := func(s *string) (*string, error) {
		if s == nil {
			return nil, nil
		}
		b, err := crypto.Open(d.CodeKey, crypto.PurposeSSOToken, *s, from)
		if err != nil {
			return nil, err
		}
		out := crypto.Seal(d.CodeKey, crypto.PurposeSSOToken, b, to)
		return &out, nil
	}
	rt, err1 := reseal(a.ProviderRefreshSealed)
	at, err2 := reseal(a.ProviderAccessSealed)
	if err := errors.Join(err1, err2); err != nil {
		d.Log.Error("sso: provider tokens unreadable", "user", u.ID, "err", err)
		return
	}
	if err := d.Store.PutSSOSession(ctx, &model.SSOSession{DeviceID: dev.ID, UserID: u.ID, ProviderRefreshSealed: rt,
		ProviderAccessSealed: at, ProviderAccessExpiresAt: a.ProviderAccessExpiresAt, UpdatedAt: d.Now()}); err != nil {
		d.Log.Error("sso: storing the provider session", "user", u.ID, "err", err)
	}
}

func sessionAAD(deviceID, userID string) []byte { return []byte("session|" + deviceID + "|" + userID) }

// ---- account resolution ----

type identityInfo struct {
	issuer, subject, email, name string
	verified                     *bool // email_verified, nil when the provider did not say
}

type resolution struct {
	user    *model.User // existing account, nil for a new one
	linked  bool        // the identity is linked to user already
	refused string      // why the login is refused (log only)
}

// resolve finds the account of an identity, porting vaultwarden's rules:
//
//   - a linked identity logs into its account;
//   - otherwise the account with the provider's email, if any:
//   - already linked to another identity: refused;
//   - an invited placeholder (no keys yet): refused only when nothing
//     invited it and nothing lets it sign up (SSO signups closed, mail off,
//     no invitation row);
//   - a real account with WARDEND_SSO_SIGNUPS_MATCH_EMAIL off: refused. The
//     account keeps working with its password (not under SSO-only, where
//     it cannot log in at all until linked). There is no admin action
//     that links an identity: to move existing accounts to SSO the
//     operator turns WARDEND_SSO_SIGNUPS_MATCH_EMAIL on for the migration;
//     otherwise the user is told to contact the administrator;
//   - else the provider must say email_verified=true (or say nothing, with
//     WARDEND_SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION); then it is linked;
//   - no account: created when SSO signups allow the address (or an admin
//     invitation exists) and the email is verified as above.
func (h *handler) resolve(ctx context.Context, id *identityInfo) (*resolution, error) {
	d := h.d
	cfg := &d.Config.SSO
	link, err := d.Store.GetSSOIdentity(ctx, id.issuer, id.subject)
	switch {
	case err == nil:
		u, err := d.Store.GetUser(ctx, link.UserID)
		if err != nil {
			return nil, err
		}
		return &resolution{user: u, linked: true}, nil
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	verifiedOK := func() string {
		switch {
		case id.verified == nil && !cfg.AllowUnknownEmailVerification:
			return "the provider does not say whether the email is verified (WARDEND_SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION)"
		case id.verified != nil && !*id.verified:
			return "the provider has not verified the email"
		}
		return ""
	}
	u, err := d.Store.GetUserByEmail(ctx, id.email)
	if errors.Is(err, store.ErrNotFound) {
		if !d.Config.SSOSignupAllowedFor(id.email) {
			invited, err := d.Store.HasAdminOrOrgInvitation(ctx, id.email)
			if err != nil {
				return nil, err
			}
			if !invited {
				return &resolution{refused: "SSO signups are closed for this address"}, nil
			}
		}
		if why := verifiedOK(); why != "" {
			return &resolution{refused: why}, nil
		}
		return &resolution{}, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := d.Store.GetSSOIdentityByUser(ctx, u.ID); err == nil {
		return &resolution{refused: "an account with this email is linked to another SSO identity"}, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	placeholder := u.PrivateKey == nil && !u.HasMasterPassword()
	if placeholder {
		// An account that had an identity and was unlinked is not a free
		// placeholder: only that identity may take it back; any other is
		// judged as for a real account (match by email).
		if formerOther, err := h.formerOther(ctx, d.Store, u.ID, id); err != nil {
			return nil, err
		} else if formerOther {
			placeholder = false
		}
	}
	if placeholder && !d.Config.SSOSignupAllowedFor(id.email) && !d.Config.MailEnabled() {
		invited, err := d.Store.HasAdminOrOrgInvitation(ctx, id.email)
		if err != nil {
			return nil, err
		}
		if !invited {
			return &resolution{refused: "no invitation for this address"}, nil
		}
	}
	if !placeholder && !cfg.SignupsMatchEmail {
		return &resolution{refused: "an account with this email exists and is not linked (WARDEND_SSO_SIGNUPS_MATCH_EMAIL is off)"}, nil
	}
	if why := verifiedOK(); why != "" {
		return &resolution{refused: why}, nil
	}
	return &resolution{user: u}, nil
}

// formerOther reports whether the account was unlinked from an identity
// other than id.
func (h *handler) formerOther(ctx context.Context, st *store.Store, userID string, id *identityInfo) (bool, error) {
	f, err := st.FormerSSOIdentity(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return f.Issuer != id.issuer || f.Subject != id.subject, nil
}

// commit creates the account and the link a resolution asked for, in one
// transaction that re-checks what resolve decided on.
func (h *handler) commit(ctx context.Context, id *identityInfo, res *resolution) (*model.User, error) {
	d := h.d
	if res.linked {
		return res.user, nil
	}
	refused := invalidGrant(msgLoginFailed)
	var u *model.User
	err := d.Store.Tx(ctx, func(tx *store.Store) error {
		now := d.Now()
		if res.user == nil {
			if _, err := tx.GetUserByEmail(ctx, id.email); err == nil {
				return refused // registered meanwhile
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			u = accounts.NewUser(d, id.email)
			if id.name != "" {
				u.Name = id.name
			}
			if id.verified != nil && *id.verified {
				u.VerifiedAt = &now
			}
			if err := tx.CreateUser(ctx, u); err != nil {
				if errors.Is(err, store.ErrConflict) {
					return refused
				}
				return err
			}
			if _, err := tx.TakeInvitation(ctx, id.email); err != nil {
				return err
			}
		} else {
			cur, err := tx.GetUser(ctx, res.user.ID)
			if err != nil {
				return err
			}
			// The account must still be what resolve saw.
			if cur.Email != res.user.Email || cur.HasMasterPassword() != res.user.HasMasterPassword() ||
				(cur.PrivateKey == nil) != (res.user.PrivateKey == nil) {
				return refused
			}
			u = cur
			// A keyless account linked by placeholder rules must not have
			// been unlinked from another identity meanwhile.
			if u.PrivateKey == nil && !u.HasMasterPassword() && !d.Config.SSO.SignupsMatchEmail {
				if other, err := h.formerOther(ctx, tx, u.ID, id); err != nil {
					return err
				} else if other {
					return refused
				}
			}
			if u.PrivateKey == nil && u.VerifiedAt == nil && id.verified != nil && *id.verified {
				// An invited placeholder: the provider proved the address.
				u.VerifiedAt, u.UpdatedAt = &now, now
				if err := tx.UpdateUser(ctx, u); err != nil {
					return err
				}
			}
		}
		if err := tx.LinkSSOIdentity(ctx, &model.SSOIdentity{UserID: u.ID, Issuer: id.issuer, Subject: id.subject, CreatedAt: now}); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return refused // linked concurrently
			}
			return err
		}
		return tx.ForgetFormerSSOIdentity(ctx, u.ID)
	})
	if err != nil {
		return nil, err
	}
	if res.user == nil {
		d.Log.Info("sso: account created", "user", u.ID, "ip", httpx.ClientIPString(ctx))
	} else {
		d.Log.Info("sso: identity linked to an existing account", "user", u.ID, "ip", httpx.ClientIPString(ctx))
	}
	return u, nil
}
