package store

import (
	"context"
	"errors"
)

// ErrStaleStamp is returned by RequireStamp when the user's security stamp is
// no longer the one the request authenticated with.
var ErrStaleStamp = errors.New("security stamp changed")

// RequireStamp fails with ErrStaleStamp unless the user's security stamp is
// still stamp. Call it inside the transaction that writes user-owned vault
// items (ciphers, folders, Sends): the write lock of that transaction
// serialises it with a key rotation, which changes the stamp in its own
// transaction, so an item written by a session that authenticated before the
// rotation (and encrypts with the old user key) cannot land after it.
func (s *Store) RequireStamp(ctx context.Context, userID, stamp string) error {
	n, err := queryInt(ctx, s, `SELECT COUNT(*) FROM users WHERE uuid=? AND security_stamp=?`, userID, stamp)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrStaleStamp
	}
	return nil
}
