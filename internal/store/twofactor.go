package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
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

// ListTwoFactorsOfTypes returns the rows of the given types of every user,
// for start-up maintenance (twofactor.sealStoredSecrets).
func (s *Store) ListTwoFactorsOfTypes(ctx context.Context, types ...int) ([]*model.TwoFactor, error) {
	if len(types) == 0 {
		return nil, nil
	}
	args := make([]any, len(types))
	for i, t := range types {
		args[i] = t
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(types)), ",")
	return collect(ctx, s, scanTwoFactor, `SELECT `+twoFactorCols+` FROM twofactor WHERE atype IN (`+marks+`)
		ORDER BY user_uuid, atype`, args...)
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

// BeginTwoFactorAttempt spends one second-factor guess of the user BEFORE the
// code is compared. It reports whether the guess may be made: false while a
// lockout runs or when threshold guesses are already spent since the last
// lockout or success. The check and the increment are one guarded UPDATE, so
// of any number of parallel requests at most threshold get true; a "locked?"
// read followed by counting only failures would let a whole burst through
// before the first failure is recorded.
//
// A correct code ends the run with ResetTwoFactorFailures (which forgets the
// spent guesses); a wrong one calls LockTwoFactorIfExhausted.
func (s *Store) BeginTwoFactorAttempt(ctx context.Context, userID string, now time.Time, threshold int) (bool, error) {
	if _, err := s.exec(ctx, `INSERT INTO twofactor_lockout (user_uuid, failures) VALUES (?, 0)
		ON CONFLICT (user_uuid) DO NOTHING`, userID); err != nil {
		return false, err
	}
	n, err := s.exec(ctx, `UPDATE twofactor_lockout SET failures = failures + 1
		WHERE user_uuid=? AND failures < ? AND (locked_until IS NULL OR locked_until <= ?)`,
		userID, threshold, tv(now))
	return n == 1, err
}

// RefundTwoFactorAttempt gives back a guess taken by BeginTwoFactorAttempt
// when the comparison could not be made (the provider failed), so an outage
// does not lock users out.
func (s *Store) RefundTwoFactorAttempt(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, `UPDATE twofactor_lockout SET failures = failures - 1 WHERE user_uuid=? AND failures > 0`, userID)
	return err
}

// LockTwoFactorIfExhausted starts a lockout when the user has spent threshold
// guesses and none runs: base long, doubled for each further lockout since
// the last success and capped at maxLock. It returns the lockout end when this
// call started one (the caller mails the user), nil otherwise. Calling it
// after a refused or a wrong attempt is safe from any number of requests:
// only the first one finds the guesses exhausted.
func (s *Store) LockTwoFactorIfExhausted(ctx context.Context, userID string, now time.Time, threshold int,
	base, maxLock time.Duration) (*time.Time, error) {
	var locked *time.Time
	err := s.Tx(ctx, func(tx *Store) error {
		var lockouts int
		err := tx.q.QueryRowContext(ctx, `SELECT lockouts FROM twofactor_lockout
			WHERE user_uuid=? AND failures >= ? AND (locked_until IS NULL OR locked_until <= ?)`,
			userID, threshold, tv(now)).Scan(&lockouts)
		if errors.Is(notFound(err), ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		d := base
		for i := 0; i < lockouts && d < maxLock; i++ {
			d *= 2
		}
		until := now.Add(min(d, maxLock))
		_, err = tx.exec(ctx, `UPDATE twofactor_lockout SET failures=0, lockouts=lockouts+1, locked_until=? WHERE user_uuid=?`,
			tv(until), userID)
		if err == nil {
			locked = &until
		}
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
