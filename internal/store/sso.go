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
// its devices; false when there was no link.
func (s *Store) UnlinkSSOIdentity(ctx context.Context, userID string) (bool, error) {
	var n int64
	err := s.Tx(ctx, func(tx *Store) error {
		var err error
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

// ---- sso_auth: logins in flight ----

const ssoAuthCols = `state_hash, binding_hash, nonce_hash, verifier_sealed, client_id, redirect_uri, client_state,
	client_challenge, code_hash, failed, issuer, subject, email, email_verified, name, provider_refresh_sealed,
	provider_access_sealed, provider_access_expires_at, created_at, callback_at`

func scanSSOAuth(r rowScanner) (*model.SSOAuth, error) {
	a := &model.SSOAuth{}
	err := r.Scan(&a.StateHash, &a.BindingHash, &a.NonceHash, &a.VerifierSealed, &a.ClientID, &a.RedirectURI,
		&a.ClientState, &a.ClientChallenge, &a.CodeHash, &a.Failed, &a.Issuer, &a.Subject, &a.Email, &a.EmailVerified,
		&a.Name, &a.ProviderRefreshSealed, &a.ProviderAccessSealed, nts(&a.ProviderAccessExpiresAt), ts(&a.CreatedAt),
		nts(&a.CallbackAt))
	if err != nil {
		return nil, notFound(err)
	}
	return a, nil
}

// CreateSSOAuth stores a login started at /identity/connect/authorize.
func (s *Store) CreateSSOAuth(ctx context.Context, a *model.SSOAuth) error {
	_, err := s.exec(ctx, `INSERT INTO sso_auth (state_hash, binding_hash, nonce_hash, verifier_sealed, client_id,
		redirect_uri, client_state, client_challenge, created_at) VALUES (?,?,?,?,?,?,?,?,?)`,
		a.StateHash, a.BindingHash, a.NonceHash, a.VerifierSealed, a.ClientID, a.RedirectURI, a.ClientState,
		a.ClientChallenge, tv(a.CreatedAt))
	if err != nil {
		return fmt.Errorf("create sso auth: %w", err)
	}
	return nil
}

// GetSSOAuthByState returns the login whose provider state hashes to
// stateHash, if it started after notBefore.
func (s *Store) GetSSOAuthByState(ctx context.Context, stateHash string, notBefore time.Time) (*model.SSOAuth, error) {
	return scanSSOAuth(s.q.QueryRowContext(ctx, `SELECT `+ssoAuthCols+` FROM sso_auth WHERE state_hash=? AND created_at>=?`,
		stateHash, tv(notBefore)))
}

// GetSSOAuthByCode returns the login that wardend's one-time code (hashed)
// belongs to, if it started after notBefore.
func (s *Store) GetSSOAuthByCode(ctx context.Context, codeHash string, notBefore time.Time) (*model.SSOAuth, error) {
	if codeHash == "" {
		return nil, ErrNotFound
	}
	return scanSSOAuth(s.q.QueryRowContext(ctx, `SELECT `+ssoAuthCols+` FROM sso_auth WHERE code_hash=? AND created_at>=?`,
		codeHash, tv(notBefore)))
}

// CompleteSSOAuth records the provider's answer for a login and the hash of
// the one-time code handed to the client. It succeeds once per login: the
// state is single use. a carries the result fields (Failed, Issuer, ...).
func (s *Store) CompleteSSOAuth(ctx context.Context, a *model.SSOAuth, now time.Time) (bool, error) {
	n, err := s.exec(ctx, `UPDATE sso_auth SET code_hash=?, failed=?, issuer=?, subject=?, email=?, email_verified=?,
		name=?, provider_refresh_sealed=?, provider_access_sealed=?, provider_access_expires_at=?, callback_at=?
		WHERE state_hash=? AND callback_at IS NULL`,
		a.CodeHash, a.Failed, a.Issuer, a.Subject, a.Email, a.EmailVerified, a.Name, a.ProviderRefreshSealed,
		a.ProviderAccessSealed, ntv(a.ProviderAccessExpiresAt), tv(now), a.StateHash)
	if err != nil {
		return false, fmt.Errorf("complete sso auth: %w", err)
	}
	return n == 1, nil
}

// TakeSSOAuth deletes the login of a one-time code; false when another
// request took it first. A login is redeemed once.
func (s *Store) TakeSSOAuth(ctx context.Context, codeHash string) (bool, error) {
	n, err := s.exec(ctx, `DELETE FROM sso_auth WHERE code_hash=?`, codeHash)
	if err != nil {
		return false, fmt.Errorf("take sso auth: %w", err)
	}
	return n == 1, nil
}

// PurgeSSOAuth deletes logins started before t.
func (s *Store) PurgeSSOAuth(ctx context.Context, t time.Time) (int64, error) {
	return s.exec(ctx, `DELETE FROM sso_auth WHERE created_at<?`, tv(t))
}

// CountSSOAuthSince counts the logins started at or after t (bounds the table).
func (s *Store) CountSSOAuthSince(ctx context.Context, t time.Time) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM sso_auth WHERE created_at>=?`, tv(t)).Scan(&n)
	return n, err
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
