package store

import (
	"context"
	"fmt"
	"time"

	"github.com/JanWelker/wardend/internal/model"
)

// ---- sso_users: identity links ----

const ssoUserCols = `user_uuid, issuer, subject, created_at`

func scanSSOIdentity(r rowScanner) (*model.SSOIdentity, error) {
	l := &model.SSOIdentity{}
	if err := r.Scan(&l.UserID, &l.Issuer, &l.Subject, ts(&l.CreatedAt)); err != nil {
		return nil, notFound(err)
	}
	return l, nil
}

// GetSSOIdentity returns the link of the provider identity (issuer, subject).
func (s *Store) GetSSOIdentity(ctx context.Context, issuer, subject string) (*model.SSOIdentity, error) {
	return scanSSOIdentity(s.q.QueryRowContext(ctx, `SELECT `+ssoUserCols+` FROM sso_users WHERE issuer=? AND subject=?`,
		issuer, subject))
}

// GetSSOIdentityByUser returns the link of a user.
func (s *Store) GetSSOIdentityByUser(ctx context.Context, userID string) (*model.SSOIdentity, error) {
	return scanSSOIdentity(s.q.QueryRowContext(ctx, `SELECT `+ssoUserCols+` FROM sso_users WHERE user_uuid=?`, userID))
}

// ListSSOIdentities returns every link, keyed by user id (admin overview).
func (s *Store) ListSSOIdentities(ctx context.Context) (map[string]*model.SSOIdentity, error) {
	list, err := collect(ctx, s, scanSSOIdentity, `SELECT `+ssoUserCols+` FROM sso_users`)
	if err != nil {
		return nil, fmt.Errorf("list sso identities: %w", err)
	}
	out := make(map[string]*model.SSOIdentity, len(list))
	for _, l := range list {
		out[l.UserID] = l
	}
	return out, nil
}

// LinkSSOIdentity binds an identity to a user. ErrConflict when the identity
// or the user is linked already.
func (s *Store) LinkSSOIdentity(ctx context.Context, l *model.SSOIdentity) error {
	_, err := s.exec(ctx, `INSERT INTO sso_users (`+ssoUserCols+`) VALUES (?,?,?,?)`,
		l.UserID, l.Issuer, l.Subject, tv(l.CreatedAt))
	if err != nil {
		return fmt.Errorf("link sso identity: %w", err)
	}
	return nil
}

// UnlinkSSOIdentity removes the user's link and the provider sessions of
// its devices, and remembers the identity (sso_former_users); false when
// there was no link.
func (s *Store) UnlinkSSOIdentity(ctx context.Context, userID string, now time.Time) (bool, error) {
	var n int64
	err := s.Tx(ctx, func(tx *Store) error {
		var err error
		if _, err = tx.exec(ctx, `INSERT INTO sso_former_users (user_uuid, issuer, subject, unlinked_at)
			SELECT user_uuid, issuer, subject, ? FROM sso_users WHERE user_uuid=?
			ON CONFLICT (user_uuid) DO UPDATE SET issuer=excluded.issuer, subject=excluded.subject,
			unlinked_at=excluded.unlinked_at`, tv(now), userID); err != nil {
			return err
		}
		if n, err = tx.exec(ctx, `DELETE FROM sso_users WHERE user_uuid=?`, userID); err != nil {
			return err
		}
		_, err = tx.exec(ctx, `DELETE FROM sso_sessions WHERE user_uuid=?`, userID)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("unlink sso identity: %w", err)
	}
	return n > 0, nil
}

// FormerSSOIdentity returns the identity the user was linked to before an
// unlink; ErrNotFound when it never was or has been linked since.
func (s *Store) FormerSSOIdentity(ctx context.Context, userID string) (*model.SSOIdentity, error) {
	l := &model.SSOIdentity{UserID: userID}
	err := s.q.QueryRowContext(ctx, `SELECT issuer, subject, unlinked_at FROM sso_former_users WHERE user_uuid=?`, userID).
		Scan(&l.Issuer, &l.Subject, ts(&l.CreatedAt))
	if err != nil {
		return nil, notFound(err)
	}
	return l, nil
}

// ForgetFormerSSOIdentity drops the record of a former link (the user is
// linked again).
func (s *Store) ForgetFormerSSOIdentity(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, `DELETE FROM sso_former_users WHERE user_uuid=?`, userID)
	return err
}

// ---- sso_auth: logins in flight ----

const ssoAuthCols = `state_hash, code_hash, client_id, redirect_uri, client_state, client_challenge, issuer,
	subject, email, email_verified, name, provider_refresh_sealed, provider_access_sealed, provider_access_expires_at,
	created_at, redeemed_at`

func scanSSOAuth(r rowScanner) (*model.SSOAuth, error) {
	a := &model.SSOAuth{}
	err := r.Scan(&a.StateHash, &a.CodeHash, &a.ClientID, &a.RedirectURI, &a.ClientState, &a.ClientChallenge,
		&a.Issuer, &a.Subject, &a.Email, &a.EmailVerified, &a.Name, &a.ProviderRefreshSealed, &a.ProviderAccessSealed,
		nts(&a.ProviderAccessExpiresAt), ts(&a.CreatedAt), nts(&a.RedeemedAt))
	if err != nil {
		return nil, notFound(err)
	}
	return a, nil
}

// CreateSSOAuth stores a login the provider completed. ErrConflict when a
// row with the same state exists: the provider state is single use.
func (s *Store) CreateSSOAuth(ctx context.Context, a *model.SSOAuth) error {
	_, err := s.exec(ctx, `INSERT INTO sso_auth (`+ssoAuthCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.StateHash, a.CodeHash, a.ClientID, a.RedirectURI, a.ClientState, a.ClientChallenge, a.Issuer, a.Subject,
		a.Email, a.EmailVerified, a.Name, a.ProviderRefreshSealed, a.ProviderAccessSealed, ntv(a.ProviderAccessExpiresAt),
		tv(a.CreatedAt), ntv(a.RedeemedAt))
	if err != nil {
		return fmt.Errorf("create sso auth: %w", err)
	}
	return nil
}

// GetSSOAuthByCode returns the unredeemed login that wardend's one-time code
// (hashed) belongs to, if it was completed after notBefore.
func (s *Store) GetSSOAuthByCode(ctx context.Context, codeHash string, notBefore time.Time) (*model.SSOAuth, error) {
	if codeHash == "" {
		return nil, ErrNotFound
	}
	return scanSSOAuth(s.q.QueryRowContext(ctx, `SELECT `+ssoAuthCols+` FROM sso_auth
		WHERE code_hash=? AND created_at>=? AND redeemed_at IS NULL`, codeHash, tv(notBefore)))
}

// TakeSSOAuth marks the login of a one-time code redeemed and drops its
// provider tokens; false when another request took it first. The row stays
// until it is purged, so its state stays used.
func (s *Store) TakeSSOAuth(ctx context.Context, codeHash string, now time.Time) (bool, error) {
	n, err := s.exec(ctx, `UPDATE sso_auth SET redeemed_at=?, provider_refresh_sealed=NULL, provider_access_sealed=NULL
		WHERE code_hash=? AND redeemed_at IS NULL`, tv(now), codeHash)
	if err != nil {
		return false, fmt.Errorf("take sso auth: %w", err)
	}
	return n == 1, nil
}

// SetSSOAuthDevice records the device and user a redeemed code was
// exchanged for, so that a later presentation of the same code can end
// that session.
func (s *Store) SetSSOAuthDevice(ctx context.Context, codeHash, deviceID, userID string) error {
	_, err := s.exec(ctx, `UPDATE sso_auth SET device_uuid=?, user_uuid=? WHERE code_hash=? AND redeemed_at IS NOT NULL`,
		deviceID, userID, codeHash)
	if err != nil {
		return fmt.Errorf("set sso auth device: %w", err)
	}
	return nil
}

// SSORedemption is what a redeemed one-time code still tells: the client
// binding it was issued with, and the device and user it was exchanged for
// ("" when none was recorded).
type SSORedemption struct {
	ClientID, RedirectURI, ClientChallenge string
	DeviceID, UserID                       string
}

// GetRedeemedSSOAuth returns the redemption of a code that was already
// exchanged, if its login was completed after notBefore; ErrNotFound for
// any other code.
func (s *Store) GetRedeemedSSOAuth(ctx context.Context, codeHash string, notBefore time.Time) (*SSORedemption, error) {
	if codeHash == "" {
		return nil, ErrNotFound
	}
	var r SSORedemption
	var dev, user *string
	err := s.q.QueryRowContext(ctx, `SELECT client_id, redirect_uri, client_challenge, device_uuid, user_uuid FROM sso_auth
		WHERE code_hash=? AND created_at>=? AND redeemed_at IS NOT NULL`, codeHash, tv(notBefore)).
		Scan(&r.ClientID, &r.RedirectURI, &r.ClientChallenge, &dev, &user)
	if err != nil {
		return nil, notFound(err)
	}
	if dev != nil && user != nil {
		r.DeviceID, r.UserID = *dev, *user
	}
	return &r, nil
}

// PurgeSSOAuth deletes logins completed before t.
func (s *Store) PurgeSSOAuth(ctx context.Context, t time.Time) (int64, error) {
	return s.exec(ctx, `DELETE FROM sso_auth WHERE created_at<?`, tv(t))
}

// ---- sso_sessions: provider sessions behind refresh token chains ----

const ssoSessionCols = `device_uuid, user_uuid, provider_refresh_sealed, provider_access_sealed,
	provider_access_expires_at, updated_at`

func scanSSOSession(r rowScanner) (*model.SSOSession, error) {
	x := &model.SSOSession{}
	err := r.Scan(&x.DeviceID, &x.UserID, &x.ProviderRefreshSealed, &x.ProviderAccessSealed,
		nts(&x.ProviderAccessExpiresAt), ts(&x.UpdatedAt))
	if err != nil {
		return nil, notFound(err)
	}
	return x, nil
}

// PutSSOSession stores (or replaces) the provider session of a device, at login.
func (s *Store) PutSSOSession(ctx context.Context, x *model.SSOSession) error {
	_, err := s.exec(ctx, `INSERT INTO sso_sessions (`+ssoSessionCols+`) VALUES (?,?,?,?,?,?)
		ON CONFLICT (device_uuid, user_uuid) DO UPDATE SET provider_refresh_sealed=excluded.provider_refresh_sealed,
		provider_access_sealed=excluded.provider_access_sealed,
		provider_access_expires_at=excluded.provider_access_expires_at, updated_at=excluded.updated_at`,
		x.DeviceID, x.UserID, x.ProviderRefreshSealed, x.ProviderAccessSealed, ntv(x.ProviderAccessExpiresAt), tv(x.UpdatedAt))
	if err != nil {
		return fmt.Errorf("put sso session: %w", err)
	}
	return nil
}

// GetSSOSession returns the provider session of a device.
func (s *Store) GetSSOSession(ctx context.Context, deviceID, userID string) (*model.SSOSession, error) {
	return scanSSOSession(s.q.QueryRowContext(ctx, `SELECT `+ssoSessionCols+` FROM sso_sessions
		WHERE device_uuid=? AND user_uuid=?`, deviceID, userID))
}

// RotateSSOSession replaces the provider tokens of a device after a refresh
// at the provider, only while the stored refresh token is still prevRefresh
// (a concurrent refresh may have rotated it already).
func (s *Store) RotateSSOSession(ctx context.Context, x *model.SSOSession, prevRefresh string) (bool, error) {
	n, err := s.exec(ctx, `UPDATE sso_sessions SET provider_refresh_sealed=?, provider_access_sealed=?,
		provider_access_expires_at=?, updated_at=? WHERE device_uuid=? AND user_uuid=? AND provider_refresh_sealed=?`,
		x.ProviderRefreshSealed, x.ProviderAccessSealed, ntv(x.ProviderAccessExpiresAt), tv(x.UpdatedAt),
		x.DeviceID, x.UserID, prevRefresh)
	if err != nil {
		return false, fmt.Errorf("rotate sso session: %w", err)
	}
	return n == 1, nil
}
