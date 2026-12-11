package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/JanWelker/wardend/internal/model"
)

// Two-factor rows. Types below 1000 are providers the user configured;
// 1000 and above are implementation details (pending challenges, the
// protected-action code) and never count as an enabled provider.

const twoFactorCols = `uuid, user_uuid, atype, enabled, data, last_used`

// TwoFactorImplTypes is the first type that is an implementation detail.
const TwoFactorImplTypes = 1000

func scanTwoFactor(r rowScanner) (*model.TwoFactor, error) {
	t := &model.TwoFactor{}
	if err := r.Scan(&t.ID, &t.UserID, &t.Type, &t.Enabled, &t.Data, &t.LastUsed); err != nil {
		return nil, notFound(err)
	}
	return t, nil
}

// GetTwoFactor returns the row of type atype of the user.
func (s *Store) GetTwoFactor(ctx context.Context, userID string, atype int) (*model.TwoFactor, error) {
	return scanTwoFactor(s.q.QueryRowContext(ctx, `SELECT `+twoFactorCols+` FROM twofactor WHERE user_uuid=? AND atype=?`,
		userID, atype))
}

// ListTwoFactors returns the user's provider rows (types below 1000).
func (s *Store) ListTwoFactors(ctx context.Context, userID string) ([]*model.TwoFactor, error) {
	return collect(ctx, s, scanTwoFactor, `SELECT `+twoFactorCols+` FROM twofactor WHERE user_uuid=? AND atype<?
		ORDER BY atype`, userID, TwoFactorImplTypes)
}

// CountTwoFactors returns the number of enabled provider rows of the user.
func (s *Store) CountTwoFactors(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM twofactor WHERE user_uuid=? AND atype<? AND enabled=1`,
		userID, TwoFactorImplTypes).Scan(&n)
	return n, err
}

// UpsertTwoFactor inserts t or replaces enabled, data and last_used of the
// user's existing row of the same type (one row per user and type).
func (s *Store) UpsertTwoFactor(ctx context.Context, t *model.TwoFactor) error {
	_, err := s.exec(ctx, `INSERT INTO twofactor (`+twoFactorCols+`) VALUES (?,?,?,?,?,?)
		ON CONFLICT (user_uuid, atype) DO UPDATE SET enabled=excluded.enabled, data=excluded.data,
		last_used=excluded.last_used`, t.ID, t.UserID, t.Type, t.Enabled, t.Data, t.LastUsed)
	if err != nil {
		return fmt.Errorf("upsert twofactor: %w", err)
	}
	return nil
}

// SwapTwoFactorData replaces the data of the row only if it still holds
// oldData. It reports whether the row was changed; false means a concurrent
// request changed it first (used to make emailed codes single-use).
func (s *Store) SwapTwoFactorData(ctx context.Context, userID string, atype int, oldData, newData string) (bool, error) {
	n, err := s.exec(ctx, `UPDATE twofactor SET data=? WHERE user_uuid=? AND atype=? AND data=?`,
		newData, userID, atype, oldData)
	if err != nil {
		return false, fmt.Errorf("swap twofactor data: %w", err)
	}
	return n == 1, nil
}

// AdvanceTwoFactorLastUsed sets last_used to step only if it is greater than
// the stored value, atomically. False means the step (or a later one) was
// already used: a replayed TOTP code.
func (s *Store) AdvanceTwoFactorLastUsed(ctx context.Context, userID string, atype int, step int64) (bool, error) {
	n, err := s.exec(ctx, `UPDATE twofactor SET last_used=? WHERE user_uuid=? AND atype=? AND last_used<?`,
		step, userID, atype, step)
	if err != nil {
		return false, fmt.Errorf("advance twofactor last_used: %w", err)
	}
	return n == 1, nil
}

// TakeTwoFactor deletes and returns the user's row of type atype, so a
// pending challenge can be used once only.
func (s *Store) TakeTwoFactor(ctx context.Context, userID string, atype int) (*model.TwoFactor, error) {
	return scanTwoFactor(s.q.QueryRowContext(ctx, `DELETE FROM twofactor WHERE user_uuid=? AND atype=?
		RETURNING `+twoFactorCols, userID, atype))
}

// DeleteTwoFactor deletes the user's row of type atype and reports whether one existed.
func (s *Store) DeleteTwoFactor(ctx context.Context, userID string, atype int) (bool, error) {
	n, err := s.exec(ctx, `DELETE FROM twofactor WHERE user_uuid=? AND atype=?`, userID, atype)
	if err != nil {
		return false, fmt.Errorf("delete twofactor: %w", err)
	}
	return n > 0, nil
}

// DeleteTwoFactors deletes every 2FA row of the user, challenges included.
func (s *Store) DeleteTwoFactors(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, `DELETE FROM twofactor WHERE user_uuid=?`, userID)
	return err
}

// SetTOTPRecover stores the hash of the user's 2FA recovery code (nil
// removes it). It bumps row_version so a request holding an older copy of
// the user cannot write the previous code back.
func (s *Store) SetTOTPRecover(ctx context.Context, userID string, hash *string) error {
	n, err := s.exec(ctx, `UPDATE users SET totp_recover=?, row_version=row_version+1 WHERE uuid=?`, hash, userID)
	if err != nil {
		return fmt.Errorf("set totp_recover: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- twofactor_incomplete ----

// MarkTwoFactorIncomplete records a login that passed the password but not
// yet 2FA. An existing record is kept unchanged, so repeated attempts cannot
// postpone the notification.
func (s *Store) MarkTwoFactorIncomplete(ctx context.Context, t *model.TwoFactorIncomplete) error {
	_, err := s.exec(ctx, `INSERT INTO twofactor_incomplete (user_uuid, device_uuid, device_name, device_type,
		login_time, ip_address) VALUES (?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
		t.UserID, t.DeviceID, t.DeviceName, t.DeviceType, tv(t.LoginTime), t.IPAddress)
	return err
}

// DeleteTwoFactorIncomplete removes the record of a user and device.
func (s *Store) DeleteTwoFactorIncomplete(ctx context.Context, userID, deviceID string) error {
	_, err := s.exec(ctx, `DELETE FROM twofactor_incomplete WHERE user_uuid=? AND device_uuid=?`, userID, deviceID)
	return err
}

// ListTwoFactorIncompleteBefore returns records older than t.
func (s *Store) ListTwoFactorIncompleteBefore(ctx context.Context, t time.Time) ([]*model.TwoFactorIncomplete, error) {
	return collect(ctx, s, func(r rowScanner) (*model.TwoFactorIncomplete, error) {
		x := &model.TwoFactorIncomplete{}
		if err := r.Scan(&x.UserID, &x.DeviceID, &x.DeviceName, &x.DeviceType, ts(&x.LoginTime), &x.IPAddress); err != nil {
			return nil, err
		}
		return x, nil
	}, `SELECT user_uuid, device_uuid, device_name, device_type, login_time, ip_address FROM twofactor_incomplete
		WHERE login_time<? ORDER BY login_time LIMIT 500`, tv(t))
}

// TwoFactorLockedUntil returns the end of the user's current 2FA lockout,
// or nil when two-step login is not locked.
func (s *Store) TwoFactorLockedUntil(ctx context.Context, userID string, now time.Time) (*time.Time, error) {
	var until *time.Time
	err := s.q.QueryRowContext(ctx, `SELECT locked_until FROM twofactor_lockout WHERE user_uuid=?`, userID).Scan(nts(&until))
	if errors.Is(notFound(err), ErrNotFound) {
		return nil, nil
	}
	if err != nil || until == nil || !now.Before(*until) {
		return nil, err
	}
	return until, nil
}

// RecordTwoFactorFailure counts one wrong second factor. Every threshold-th
// failure locks two-step login for base, doubled for each further lockout
// since the last success and capped at maxLock. It returns the lockout end
// when this failure started a lockout, nil otherwise.
func (s *Store) RecordTwoFactorFailure(ctx context.Context, userID string, now time.Time, threshold int,
	base, maxLock time.Duration) (*time.Time, error) {
	var locked *time.Time
	err := s.Tx(ctx, func(tx *Store) error {
		var failures, lockouts int
		err := tx.q.QueryRowContext(ctx, `INSERT INTO twofactor_lockout (user_uuid, failures) VALUES (?, 1)
			ON CONFLICT (user_uuid) DO UPDATE SET failures = failures + 1
			RETURNING failures, lockouts`, userID).Scan(&failures, &lockouts)
		if err != nil {
			return err
		}
		if failures < threshold {
			return nil
		}
		d := base
		for i := 0; i < lockouts && d < maxLock; i++ {
			d *= 2
		}
		until := now.Add(min(d, maxLock))
		locked = &until
		_, err = tx.exec(ctx, `UPDATE twofactor_lockout SET failures=0, lockouts=lockouts+1, locked_until=? WHERE user_uuid=?`,
			tv(until), userID)
		return err
	})
	return locked, err
}

// ResetTwoFactorFailures forgets the user's failures and lockouts after a
// successful two-step login.
func (s *Store) ResetTwoFactorFailures(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, `DELETE FROM twofactor_lockout WHERE user_uuid=?`, userID)
	return err
}
