package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/model"
)

const userCols = `uuid, enabled, created_at, updated_at, verified_at, last_verifying_at, login_verify_count,
	email, email_new, email_new_token, email_new_token_expires_at, name, password_hash, salt, password_iterations,
	password_hint, akey, private_key, public_key, totp_recover, security_stamp, stamp_exception,
	equivalent_domains, excluded_globals, client_kdf_type, client_kdf_iter, client_kdf_memory,
	client_kdf_parallelism, api_key, avatar_color, external_id, key_id, signed_public_key, security_state,
	security_version, v2_upgrade_token, row_version`

func scanUser(r rowScanner) (*model.User, error) {
	u := &model.User{}
	err := r.Scan(&u.ID, &u.Enabled, ts(&u.CreatedAt), ts(&u.UpdatedAt), nts(&u.VerifiedAt), nts(&u.LastVerifyingAt),
		&u.LoginVerifyCount, &u.Email, &u.EmailNew, &u.EmailNewToken, nts(&u.EmailNewTokenExpiresAt), &u.Name,
		&u.PasswordHash, &u.Salt, &u.PasswordIterations, &u.PasswordHint, &u.AKey, &u.PrivateKey, &u.PublicKey,
		&u.TOTPRecover, &u.SecurityStamp, &u.StampException, &u.EquivalentDomains, &u.ExcludedGlobals,
		&u.ClientKDFType, &u.ClientKDFIter, &u.ClientKDFMemory, &u.ClientKDFParallelism, &u.APIKey, &u.AvatarColor,
		&u.ExternalID, &u.KeyID, &u.SignedPublicKey, &u.SecurityState, &u.SecurityVersion, &u.V2UpgradeToken, &u.RowVersion)
	if err != nil {
		return nil, notFound(err)
	}
	return u, nil
}

func userArgs(u *model.User) []any {
	return []any{u.ID, u.Enabled, tv(u.CreatedAt), tv(u.UpdatedAt), ntv(u.VerifiedAt), ntv(u.LastVerifyingAt),
		u.LoginVerifyCount, u.Email, u.EmailNew, u.EmailNewToken, ntv(u.EmailNewTokenExpiresAt), u.Name,
		nonNilBytes(u.PasswordHash), nonNilBytes(u.Salt), u.PasswordIterations, u.PasswordHint, u.AKey, u.PrivateKey,
		u.PublicKey, u.TOTPRecover, u.SecurityStamp, u.StampException, u.EquivalentDomains, u.ExcludedGlobals,
		u.ClientKDFType, u.ClientKDFIter, u.ClientKDFMemory, u.ClientKDFParallelism, u.APIKey, u.AvatarColor,
		u.ExternalID, u.KeyID, u.SignedPublicKey, u.SecurityState, u.SecurityVersion, u.V2UpgradeToken, u.RowVersion}
}

func nonNilBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// NormalizeEmail lowercases and trims an email address. Every lookup and
// insert uses it.
func NormalizeEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

// CreateUser inserts u. The email is normalized. Returns ErrConflict when the
// email is taken.
func (s *Store) CreateUser(ctx context.Context, u *model.User) error {
	u.Email = NormalizeEmail(u.Email)
	if u.EquivalentDomains == "" {
		u.EquivalentDomains = "[]"
	}
	if u.ExcludedGlobals == "" {
		u.ExcludedGlobals = "[]"
	}
	_, err := s.exec(ctx, `INSERT INTO users (`+userCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		userArgs(u)...)
	if err != nil {
		return fmt.Errorf("create user: %w", err)
	}
	return nil
}

// UpdateUser writes every column of u. Callers set UpdatedAt.
//
// The write only happens if the row is still at u.RowVersion, i.e. nobody
// changed the user since u was loaded; otherwise it returns ErrStale. This
// stops a request that authenticated (and loaded the user) before a password,
// email or stamp change from writing the old stamp and hash back when it
// finishes later. Callers that hit ErrStale reload the user and retry or fail.
func (s *Store) UpdateUser(ctx context.Context, u *model.User) error {
	u.Email = NormalizeEmail(u.Email)
	args := userArgs(u)
	n, err := s.exec(ctx, `UPDATE users SET enabled=?, created_at=?, updated_at=?, verified_at=?, last_verifying_at=?,
		login_verify_count=?, email=?, email_new=?, email_new_token=?, email_new_token_expires_at=?, name=?,
		password_hash=?, salt=?, password_iterations=?, password_hint=?, akey=?, private_key=?, public_key=?,
		totp_recover=?, security_stamp=?, stamp_exception=?, equivalent_domains=?, excluded_globals=?,
		client_kdf_type=?, client_kdf_iter=?, client_kdf_memory=?, client_kdf_parallelism=?, api_key=?,
		avatar_color=?, external_id=?, key_id=?, signed_public_key=?, security_state=?, security_version=?,
		v2_upgrade_token=?, row_version=row_version+1 WHERE uuid=? AND row_version=?`,
		append(args[1:len(args)-1], args[0], u.RowVersion)...)
	if err != nil {
		return fmt.Errorf("update user: %w", err)
	}
	if n == 0 {
		var exists int
		if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE uuid=?`, u.ID).Scan(&exists); err != nil {
			return fmt.Errorf("update user: %w", err)
		}
		if exists > 0 {
			return ErrStale
		}
		return ErrNotFound
	}
	u.RowVersion++
	return nil
}

// GetUser returns the user with id.
func (s *Store) GetUser(ctx context.Context, id string) (*model.User, error) {
	return scanUser(s.q.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE uuid=?`, id))
}

// GetUserByEmail returns the user with the (normalized) email.
func (s *Store) GetUserByEmail(ctx context.Context, email string) (*model.User, error) {
	return scanUser(s.q.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE email=?`, NormalizeEmail(email)))
}

// ListUsers returns all users ordered by email (admin panel).
func (s *Store) ListUsers(ctx context.Context) ([]*model.User, error) {
	return collect(ctx, s, scanUser, `SELECT `+userCols+` FROM users ORDER BY email`)
}

// CountUsers returns the number of users.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// DeleteUser deletes the user; foreign keys cascade to devices, ciphers,
// folders, sends, memberships, 2FA, emergency access and auth requests.
func (s *Store) DeleteUser(ctx context.Context, id string) error {
	n, err := s.exec(ctx, `DELETE FROM users WHERE uuid=?`, id)
	if err != nil {
		return fmt.Errorf("delete user: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// TouchUser sets the user's revision date (updated_at) to now. Clients
// compare it with their last sync to decide whether to sync again, so every
// change to a user's vault data must call it (or TouchUsers).
func (s *Store) TouchUser(ctx context.Context, id string, now time.Time) error {
	_, err := s.exec(ctx, `UPDATE users SET updated_at=? WHERE uuid=?`, tv(now), id)
	return err
}

// TouchUsers is TouchUser for several users.
func (s *Store) TouchUsers(ctx context.Context, ids []string, now time.Time) error {
	for _, id := range ids {
		if err := s.TouchUser(ctx, id, now); err != nil {
			return err
		}
	}
	return nil
}

// UpdatePasswordIterations atomically upgrades the stored hash of u to more
// iterations, only if the row is unchanged since u was loaded (a concurrent
// password change wins; ErrStale then). On success u is updated in place.
func (s *Store) UpdatePasswordIterations(ctx context.Context, u *model.User, newHash []byte, iterations int) error {
	n, err := s.exec(ctx, `UPDATE users SET password_hash=?, password_iterations=?, row_version=row_version+1
		WHERE uuid=? AND row_version=?`, newHash, iterations, u.ID, u.RowVersion)
	if err != nil {
		return fmt.Errorf("update password iterations: %w", err)
	}
	if n == 0 {
		return ErrStale
	}
	u.PasswordHash, u.PasswordIterations = newHash, iterations
	u.RowVersion++
	return nil
}

// GetSignatureKeyPair returns the v2 signature key pair of the user.
func (s *Store) GetSignatureKeyPair(ctx context.Context, userID string) (*model.UserSignatureKeyPair, error) {
	k := &model.UserSignatureKeyPair{}
	err := s.q.QueryRowContext(ctx, `SELECT uuid, user_uuid, signature_algorithm, signing_key, verifying_key,
		created_at, updated_at FROM user_signature_key_pairs WHERE user_uuid=?`, userID).
		Scan(&k.ID, &k.UserID, &k.SignatureAlgorithm, &k.SigningKey, &k.VerifyingKey, ts(&k.CreatedAt), ts(&k.UpdatedAt))
	if err != nil {
		return nil, notFound(err)
	}
	return k, nil
}

// UpsertSignatureKeyPair stores the v2 signature key pair of a user.
func (s *Store) UpsertSignatureKeyPair(ctx context.Context, k *model.UserSignatureKeyPair) error {
	_, err := s.exec(ctx, `INSERT INTO user_signature_key_pairs (uuid, user_uuid, signature_algorithm, signing_key,
		verifying_key, created_at, updated_at) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT (user_uuid) DO UPDATE SET signature_algorithm=excluded.signature_algorithm,
		signing_key=excluded.signing_key, verifying_key=excluded.verifying_key, updated_at=excluded.updated_at`,
		k.ID, k.UserID, k.SignatureAlgorithm, k.SigningKey, k.VerifyingKey, tv(k.CreatedAt), tv(k.UpdatedAt))
	return err
}

// AddInvitation records an admin or organization invitation for email
// (idempotent; it also marks an emergency-only row as such an invitation).
func (s *Store) AddInvitation(ctx context.Context, email string) error {
	_, err := s.exec(ctx, `INSERT INTO invitations (email, origin) VALUES (?, 'invite')
		ON CONFLICT (email) DO UPDATE SET origin='invite'`, NormalizeEmail(email))
	return err
}

// AddEmergencyInvitation records an emergency-access invitation for email
// (idempotent; an existing row keeps its origin).
func (s *Store) AddEmergencyInvitation(ctx context.Context, email string) error {
	_, err := s.exec(ctx, `INSERT INTO invitations (email, origin) VALUES (?, 'emergency') ON CONFLICT DO NOTHING`,
		NormalizeEmail(email))
	return err
}

// HasInvitation reports whether email has an open invitation of any origin.
func (s *Store) HasInvitation(ctx context.Context, email string) (bool, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM invitations WHERE email=?`, NormalizeEmail(email)).Scan(&n)
	return n > 0, err
}

// HasAdminOrOrgInvitation reports whether email has an open admin or
// organization invitation (not only an emergency-access one).
func (s *Store) HasAdminOrOrgInvitation(ctx context.Context, email string) (bool, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM invitations WHERE email=? AND origin='invite'`,
		NormalizeEmail(email)).Scan(&n)
	return n > 0, err
}

// TakeInvitation deletes the invitation for email and reports whether one existed.
func (s *Store) TakeInvitation(ctx context.Context, email string) (bool, error) {
	n, err := s.exec(ctx, `DELETE FROM invitations WHERE email=?`, NormalizeEmail(email))
	return n > 0, err
}
