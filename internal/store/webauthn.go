package store

import (
	"context"
	"fmt"
	"time"

	"github.com/JanWelker/wardend/internal/model"
)

// Passkeys used for login (webauthn_credentials). 2FA security keys live in
// the twofactor table instead.

const webAuthnCols = `uuid, user_uuid, name, credential_id, credential, supports_prf, encrypted_user_key,
	encrypted_public_key, encrypted_private_key, last_challenge_issued_at, created_at, updated_at`

func scanWebAuthnCredential(r rowScanner) (*model.WebAuthnCredential, error) {
	c := &model.WebAuthnCredential{}
	err := r.Scan(&c.ID, &c.UserID, &c.Name, &c.CredentialID, &c.Credential, &c.SupportsPRF, &c.EncryptedUserKey,
		&c.EncryptedPublicKey, &c.EncryptedPrivateKey, &c.LastChallengeIssuedAt, ts(&c.CreatedAt), ts(&c.UpdatedAt))
	if err != nil {
		return nil, notFound(err)
	}
	return c, nil
}

// CreateWebAuthnCredential inserts c. ErrConflict when the user already has
// a credential with the same credential id.
func (s *Store) CreateWebAuthnCredential(ctx context.Context, c *model.WebAuthnCredential) error {
	_, err := s.exec(ctx, `INSERT INTO webauthn_credentials (`+webAuthnCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.UserID, c.Name, c.CredentialID, c.Credential, c.SupportsPRF, c.EncryptedUserKey, c.EncryptedPublicKey,
		c.EncryptedPrivateKey, c.LastChallengeIssuedAt, tv(c.CreatedAt), tv(c.UpdatedAt))
	if err != nil {
		return fmt.Errorf("create webauthn credential: %w", err)
	}
	return nil
}

// ListWebAuthnCredentials returns the user's passkeys, oldest first.
func (s *Store) ListWebAuthnCredentials(ctx context.Context, userID string) ([]*model.WebAuthnCredential, error) {
	return collect(ctx, s, scanWebAuthnCredential, `SELECT `+webAuthnCols+` FROM webauthn_credentials
		WHERE user_uuid=? ORDER BY created_at, uuid`, userID)
}

// GetWebAuthnCredentialByCredID returns the user's passkey with the
// (base64url) credential id.
func (s *Store) GetWebAuthnCredentialByCredID(ctx context.Context, userID, credID string) (*model.WebAuthnCredential, error) {
	return scanWebAuthnCredential(s.q.QueryRowContext(ctx, `SELECT `+webAuthnCols+` FROM webauthn_credentials
		WHERE user_uuid=? AND credential_id=?`, userID, credID))
}

// UseWebAuthnChallenge stores the updated credential (signature counter) and
// marks the challenge issued at issuedAt (a monotonic time chosen by the
// caller) as answered, only if no
// challenge issued at or after it was answered before. False means the
// assertion was replayed or an older challenge came back after a newer one.
func (s *Store) UseWebAuthnChallenge(ctx context.Context, id, userID string, issuedAt int64, credential string, now time.Time) (bool, error) {
	n, err := s.exec(ctx, `UPDATE webauthn_credentials SET credential=?, last_challenge_issued_at=?, updated_at=?
		WHERE uuid=? AND user_uuid=? AND (last_challenge_issued_at IS NULL OR last_challenge_issued_at<?)`,
		credential, issuedAt, tv(now), id, userID, issuedAt)
	if err != nil {
		return false, fmt.Errorf("use webauthn challenge: %w", err)
	}
	return n == 1, nil
}

// SetWebAuthnPRFKeys stores the PRF unlock keys of the user's passkey.
func (s *Store) SetWebAuthnPRFKeys(ctx context.Context, id, userID, userKey, publicKey, privateKey string, now time.Time) error {
	n, err := s.exec(ctx, `UPDATE webauthn_credentials SET encrypted_user_key=?, encrypted_public_key=?,
		encrypted_private_key=?, updated_at=? WHERE uuid=? AND user_uuid=?`,
		userKey, publicKey, privateKey, tv(now), id, userID)
	if err != nil {
		return fmt.Errorf("set webauthn prf keys: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// RotateWebAuthnKeys replaces the user key and public key of a passkey
// during key rotation.
func (s *Store) RotateWebAuthnKeys(ctx context.Context, id, userID, userKey, publicKey string, now time.Time) error {
	n, err := s.exec(ctx, `UPDATE webauthn_credentials SET encrypted_user_key=?, encrypted_public_key=?, updated_at=?
		WHERE uuid=? AND user_uuid=?`, userKey, publicKey, tv(now), id, userID)
	if err != nil {
		return fmt.Errorf("rotate webauthn keys: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteWebAuthnCredential deletes the user's passkey; ErrNotFound when the
// user has none with that id (including other users' ids).
func (s *Store) DeleteWebAuthnCredential(ctx context.Context, id, userID string) error {
	n, err := s.exec(ctx, `DELETE FROM webauthn_credentials WHERE uuid=? AND user_uuid=?`, id, userID)
	if err != nil {
		return fmt.Errorf("delete webauthn credential: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
