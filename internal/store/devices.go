package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/JanWelker/wardend/internal/model"
)

const deviceCols = `uuid, user_uuid, created_at, updated_at, name, atype, push_uuid, push_token, refresh_token,
	refresh_token_prev, refresh_expires_at, refresh_scope, twofactor_remember, encrypted_private_key, encrypted_public_key,
	encrypted_user_key, refresh_stamp, refresh_rotated_at, refresh_chain_started_at`

func scanDevice(r rowScanner) (*model.Device, error) {
	d := &model.Device{}
	err := r.Scan(&d.ID, &d.UserID, ts(&d.CreatedAt), ts(&d.UpdatedAt), &d.Name, &d.Type, &d.PushUUID, &d.PushToken,
		&d.RefreshTokenHash, &d.RefreshTokenPrev, nts(&d.RefreshExpiresAt), &d.RefreshScope, &d.TwoFactorRemember,
		&d.EncryptedPrivateKey, &d.EncryptedPublicKey, &d.EncryptedUserKey, &d.RefreshStamp,
		nts(&d.RefreshRotatedAt), nts(&d.RefreshChainStartedAt))
	if err != nil {
		return nil, notFound(err)
	}
	return d, nil
}

// CreateDevice inserts d.
func (s *Store) CreateDevice(ctx context.Context, d *model.Device) error {
	_, err := s.exec(ctx, `INSERT INTO devices (`+deviceCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.UserID, tv(d.CreatedAt), tv(d.UpdatedAt), d.Name, d.Type, d.PushUUID, d.PushToken,
		d.RefreshTokenHash, d.RefreshTokenPrev, ntv(d.RefreshExpiresAt), d.RefreshScope, d.TwoFactorRemember,
		d.EncryptedPrivateKey, d.EncryptedPublicKey, d.EncryptedUserKey, d.RefreshStamp,
		ntv(d.RefreshRotatedAt), ntv(d.RefreshChainStartedAt))
	if err != nil {
		return fmt.Errorf("create device: %w", err)
	}
	return nil
}

// UpdateDevice writes every column of d.
func (s *Store) UpdateDevice(ctx context.Context, d *model.Device) error {
	n, err := s.exec(ctx, `UPDATE devices SET updated_at=?, name=?, atype=?, push_uuid=?, push_token=?,
		refresh_token=?, refresh_token_prev=?, refresh_expires_at=?, refresh_scope=?, twofactor_remember=?,
		encrypted_private_key=?, encrypted_public_key=?, encrypted_user_key=?, refresh_stamp=? WHERE uuid=? AND user_uuid=?`,
		tv(d.UpdatedAt), d.Name, d.Type, d.PushUUID, d.PushToken, d.RefreshTokenHash, d.RefreshTokenPrev, ntv(d.RefreshExpiresAt),
		d.RefreshScope, d.TwoFactorRemember, d.EncryptedPrivateKey, d.EncryptedPublicKey, d.EncryptedUserKey,
		d.RefreshStamp, d.ID, d.UserID)
	if err != nil {
		return fmt.Errorf("update device: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetDevice returns the device id of user userID. Device ids are chosen by
// clients, so lookups are always scoped to the user.
func (s *Store) GetDevice(ctx context.Context, id, userID string) (*model.Device, error) {
	return scanDevice(s.q.QueryRowContext(ctx, `SELECT `+deviceCols+` FROM devices WHERE uuid=? AND user_uuid=?`, id, userID))
}

// ListDevices returns the user's devices, most recently used first.
func (s *Store) ListDevices(ctx context.Context, userID string) ([]*model.Device, error) {
	return collect(ctx, s, scanDevice, `SELECT `+deviceCols+` FROM devices WHERE user_uuid=? ORDER BY updated_at DESC`, userID)
}

// GetDeviceByRefreshHash returns the device whose current or previous
// refresh token generation has the given hash.
func (s *Store) GetDeviceByRefreshHash(ctx context.Context, hash string) (*model.Device, error) {
	if hash == "" {
		return nil, ErrNotFound
	}
	return scanDevice(s.q.QueryRowContext(ctx, `SELECT `+deviceCols+` FROM devices
		WHERE refresh_token=? OR refresh_token_prev=? LIMIT 1`, hash, hash))
}

// SetRefreshToken starts a new refresh token chain for the device (at login),
// bound to the security stamp the login was checked against. The refresh
// grant refuses the chain once the user's stamp differs, so a login that
// finishes after a password change, or a stamp rotation that forgot
// RevokeRefreshTokens, cannot keep a session alive.
func (s *Store) SetRefreshToken(ctx context.Context, id, userID, hash, scope, stamp string, expires, now time.Time) error {
	return s.Tx(ctx, func(tx *Store) error {
		_, err := tx.exec(ctx, `UPDATE devices SET refresh_token=?, refresh_token_prev='', refresh_expires_at=?,
			refresh_scope=?, refresh_stamp=?, updated_at=?, refresh_rotated_at=NULL, refresh_chain_started_at=?
			WHERE uuid=? AND user_uuid=?`,
			hash, tv(expires), scope, stamp, tv(now), tv(now), id, userID)
		if err != nil {
			return err
		}
		_, err = tx.exec(ctx, `DELETE FROM refresh_tokens_retired WHERE device_uuid=? AND user_uuid=?`, id, userID)
		return err
	})
}

// maxRetiredPerDevice bounds the remembered superseded generations per
// device; older ones are no longer recognised as reuse.
const maxRetiredPerDevice = 64

// RotateRefreshToken moves the device's chain one generation forward after
// its CURRENT token (presentedHash) was used: the current hash becomes the
// previous one (accepted for a short grace window by the caller), the
// previous one is retired, newHash becomes current. Reports false when
// presentedHash is no longer current (a concurrent rotation won), which
// callers treat as an invalid grant. The previous generation is never
// rotated from, so a copy of an old token cannot fork the chain.
func (s *Store) RotateRefreshToken(ctx context.Context, id, userID, presentedHash, newHash string, expires, now time.Time) (bool, error) {
	if presentedHash == "" {
		return false, nil
	}
	ok := false
	err := s.Tx(ctx, func(tx *Store) error {
		var prev string
		err := tx.q.QueryRowContext(ctx, `SELECT refresh_token_prev FROM devices WHERE uuid=? AND user_uuid=? AND refresh_token=?`,
			id, userID, presentedHash).Scan(&prev)
		if err != nil {
			if errors.Is(notFound(err), ErrNotFound) {
				return nil
			}
			return err
		}
		if _, err := tx.exec(ctx, `UPDATE devices SET refresh_token_prev=refresh_token, refresh_token=?, refresh_expires_at=?,
			refresh_rotated_at=?, updated_at=? WHERE uuid=? AND user_uuid=? AND refresh_token=?`,
			newHash, tv(expires), tv(now), tv(now), id, userID, presentedHash); err != nil {
			return err
		}
		ok = true
		if prev == "" {
			return nil
		}
		if _, err := tx.exec(ctx, `INSERT INTO refresh_tokens_retired (hash, device_uuid, user_uuid, retired_at)
			VALUES (?,?,?,?) ON CONFLICT DO NOTHING`, prev, id, userID, tv(now)); err != nil {
			return err
		}
		_, err = tx.exec(ctx, `DELETE FROM refresh_tokens_retired WHERE device_uuid=? AND user_uuid=? AND hash NOT IN
			(SELECT hash FROM refresh_tokens_retired WHERE device_uuid=? AND user_uuid=? ORDER BY retired_at DESC LIMIT ?)`,
			id, userID, id, userID, maxRetiredPerDevice)
		return err
	})
	return ok && err == nil, err
}

// RetiredRefreshOwner returns the device and user of a superseded refresh
// token hash, or ErrNotFound.
func (s *Store) RetiredRefreshOwner(ctx context.Context, hash string) (deviceID, userID string, err error) {
	err = s.q.QueryRowContext(ctx, `SELECT device_uuid, user_uuid FROM refresh_tokens_retired WHERE hash=?`, hash).
		Scan(&deviceID, &userID)
	return deviceID, userID, notFound(err)
}

// RevokeRefreshTokens invalidates the refresh tokens of every device of the
// user, e.g. after a security stamp rotation.
func (s *Store) RevokeRefreshTokens(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, `UPDATE devices SET refresh_token='', refresh_token_prev='', refresh_expires_at=NULL
		WHERE user_uuid=?`, userID)
	return err
}

// RevokeDeviceRefreshToken invalidates the refresh tokens of one device.
func (s *Store) RevokeDeviceRefreshToken(ctx context.Context, id, userID string) error {
	_, err := s.exec(ctx, `UPDATE devices SET refresh_token='', refresh_token_prev='', refresh_expires_at=NULL
		WHERE uuid=? AND user_uuid=?`, id, userID)
	return err
}

// SetTwoFactorRemember stores the hash of a 2FA remember token (nil clears it).
func (s *Store) SetTwoFactorRemember(ctx context.Context, id, userID string, hash *string) error {
	_, err := s.exec(ctx, `UPDATE devices SET twofactor_remember=? WHERE uuid=? AND user_uuid=?`, hash, id, userID)
	return err
}

// ClearTwoFactorRemember clears the remember token of every device of the user.
func (s *Store) ClearTwoFactorRemember(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, `UPDATE devices SET twofactor_remember=NULL WHERE user_uuid=?`, userID)
	return err
}

// SetDevicePushToken stores (or clears, with nil) the push token of a device.
func (s *Store) SetDevicePushToken(ctx context.Context, id, userID string, token *string) error {
	n, err := s.exec(ctx, `UPDATE devices SET push_token=? WHERE uuid=? AND user_uuid=?`, token, id, userID)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// ClearDeviceKeys removes trusted-device encryption keys from the given devices of the user.
func (s *Store) ClearDeviceKeys(ctx context.Context, userID string, ids []string) error {
	for _, id := range ids {
		if _, err := s.exec(ctx, `UPDATE devices SET encrypted_private_key=NULL, encrypted_public_key=NULL,
			encrypted_user_key=NULL WHERE uuid=? AND user_uuid=?`, id, userID); err != nil {
			return err
		}
	}
	return nil
}

// DeleteDevice removes a device of the user.
func (s *Store) DeleteDevice(ctx context.Context, id, userID string) error {
	n, err := s.exec(ctx, `DELETE FROM devices WHERE uuid=? AND user_uuid=?`, id, userID)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// DeviceExists reports whether a device id is registered for the user with email.
func (s *Store) DeviceExists(ctx context.Context, email, deviceID string) (bool, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices d JOIN users u ON u.uuid = d.user_uuid
		WHERE u.email=? AND d.uuid=?`, NormalizeEmail(email), deviceID).Scan(&n)
	return n > 0, err
}
