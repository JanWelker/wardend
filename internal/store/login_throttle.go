package store

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// LoginAttempt is the outcome of BeginLoginAttempt.
type LoginAttempt int

const (
	// LoginAttemptAllowed: the attempt is counted and the password may be checked.
	LoginAttemptAllowed LoginAttempt = iota
	// LoginAttemptRefused: a waiting window runs, or the attempts before the
	// next window are spent; nothing was counted and nothing may be checked.
	LoginAttemptRefused
	// LoginAttemptUntracked: the table is full of addresses that cannot be
	// forgotten yet; the password may be checked, limited by the in-memory
	// limiters only.
	LoginAttemptUntracked
)

// LoginDevice names the device a per-device login throttle row belongs to.
type LoginDevice struct {
	DeviceID string
	UserID   string
}

// BeginLoginAttempt counts one master password check of the address whose
// keyed hash is addressHash BEFORE the password is compared. The check and
// the increment are one guarded UPDATE, as BeginTwoFactorAttempt: of any
// number of parallel requests at most threshold pass between two windows, and
// two parallel failures are both counted.
//
// The table holds at most maxEntries address rows. A new address over that
// bound takes the place of the least recently used address that never
// reached a window (it has fewer than threshold failures to lose); an address
// with a window history is kept until DeleteIdleLoginThrottles forgets it.
//
// With dev, a new row belongs to that device (a device that completed a
// login before): such rows are bounded by the devices table, are not counted
// against maxEntries, are never evicted, and are deleted with the device.
func (s *Store) BeginLoginAttempt(ctx context.Context, addressHash string, dev *LoginDevice, now time.Time,
	threshold, maxEntries int) (LoginAttempt, error) {
	const count = `UPDATE login_throttle SET failures = failures + 1, updated_at = ?
		WHERE address_hash=? AND failures < ? AND (locked_until IS NULL OR locked_until <= ?)`
	n, err := s.exec(ctx, count, tv(now), addressHash, threshold, tv(now))
	if err != nil {
		return 0, fmt.Errorf("count login attempt: %w", err)
	}
	if n == 1 {
		return LoginAttemptAllowed, nil
	}
	// No row, or the row refuses. Decided under the writer lock, so a
	// concurrent first attempt of the same address cannot slip past.
	res := LoginAttemptRefused
	err = s.Tx(ctx, func(tx *Store) error {
		var exists bool
		if err := tx.q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM login_throttle WHERE address_hash=?)`,
			addressHash).Scan(&exists); err != nil {
			return err
		}
		if exists {
			n, err := tx.exec(ctx, count, tv(now), addressHash, threshold, tv(now))
			if n == 1 {
				res = LoginAttemptAllowed
			}
			return err
		}
		if dev != nil {
			if _, err := tx.exec(ctx, `INSERT INTO login_throttle (address_hash, failures, lockouts, updated_at, device_uuid, user_uuid)
				VALUES (?, 1, 0, ?, ?, ?)`, addressHash, tv(now), dev.DeviceID, dev.UserID); err != nil {
				return err
			}
			res = LoginAttemptAllowed
			return nil
		}
		var rows int
		if err := tx.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM login_throttle WHERE device_uuid IS NULL`).Scan(&rows); err != nil {
			return err
		}
		if rows >= maxEntries {
			n, err := tx.exec(ctx, `DELETE FROM login_throttle WHERE address_hash = (SELECT address_hash FROM login_throttle
				WHERE lockouts = 0 AND device_uuid IS NULL ORDER BY updated_at, address_hash LIMIT 1)`)
			if err != nil {
				return err
			}
			if n == 0 {
				res = LoginAttemptUntracked
				return nil
			}
		}
		if _, err := tx.exec(ctx, `INSERT INTO login_throttle (address_hash, failures, lockouts, updated_at)
			VALUES (?, 1, 0, ?)`, addressHash, tv(now)); err != nil {
			return err
		}
		res = LoginAttemptAllowed
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("begin login attempt: %w", err)
	}
	return res, nil
}

// LockLoginIfExhausted starts a waiting window when the address has spent
// threshold attempts and none runs: base long, doubled for each further
// window since the last success, capped at maxLock. It returns the window's
// end and its number since the last success (1 for the first) when this call
// started one, nil and 0 otherwise. Safe from any number of requests: only
// the first finds the attempts exhausted.
func (s *Store) LockLoginIfExhausted(ctx context.Context, addressHash string, now time.Time, threshold int,
	base, maxLock time.Duration) (*time.Time, int, error) {
	var locked *time.Time
	var number int
	err := s.Tx(ctx, func(tx *Store) error {
		var lockouts int
		err := tx.q.QueryRowContext(ctx, `SELECT lockouts FROM login_throttle
			WHERE address_hash=? AND failures >= ? AND (locked_until IS NULL OR locked_until <= ?)`,
			addressHash, threshold, tv(now)).Scan(&lockouts)
		if errors.Is(notFound(err), ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		until := now.Add(lockoutDuration(base, maxLock, lockouts))
		if _, err := tx.exec(ctx, `UPDATE login_throttle SET failures=0, lockouts=lockouts+1, locked_until=?, updated_at=?
			WHERE address_hash=?`, tv(until), tv(now), addressHash); err != nil {
			return err
		}
		locked, number = &until, lockouts+1
		return nil
	})
	if err != nil {
		return nil, 0, fmt.Errorf("lock login: %w", err)
	}
	return locked, number, nil
}

// LoginLockedUntil returns the end of the address's running window, nil when
// none runs.
func (s *Store) LoginLockedUntil(ctx context.Context, addressHash string, now time.Time) (*time.Time, error) {
	var until *time.Time
	err := s.q.QueryRowContext(ctx, `SELECT locked_until FROM login_throttle
		WHERE address_hash=? AND locked_until > ?`, addressHash, tv(now)).Scan(nts(&until))
	if errors.Is(notFound(err), ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("login locked until: %w", err)
	}
	return until, nil
}

// ResetLoginFailures forgets the address's failures and windows after a
// correct password.
func (s *Store) ResetLoginFailures(ctx context.Context, addressHash string) error {
	_, err := s.exec(ctx, `DELETE FROM login_throttle WHERE address_hash=?`, addressHash)
	return err
}

// DeleteIdleLoginThrottles forgets addresses without a failure since before
// and whose last window (if any) ended before it.
func (s *Store) DeleteIdleLoginThrottles(ctx context.Context, before time.Time) (int64, error) {
	return s.exec(ctx, `DELETE FROM login_throttle WHERE updated_at < ? AND (locked_until IS NULL OR locked_until < ?)`,
		tv(before), tv(before))
}

// lockoutDuration is base doubled once per earlier lockout, at most maxLock.
// Shared by the second-factor lockout and the login throttle.
func lockoutDuration(base, maxLock time.Duration, lockouts int) time.Duration {
	d := base
	for i := 0; i < lockouts && d < maxLock; i++ {
		d *= 2
	}
	return min(d, maxLock)
}
