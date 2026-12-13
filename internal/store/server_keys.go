package store

import (
	"context"
	"fmt"
	"time"

	"github.com/JanWelker/wardend/internal/crypto"
)

// Names of the rows of server_keys.
const (
	ServerKeySigning = "signing" // rsa_key.pem
	ServerKeyCode    = "code"    // code.key
)

// ServerKeyIDs returns the recorded key identifiers by name. A name without
// a row is missing from the map; "" means a new key was about to be created.
func (s *Store) ServerKeyIDs(ctx context.Context) (map[string]string, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT name, key_id FROM server_keys`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, id string
		if err := rows.Scan(&name, &id); err != nil {
			return nil, err
		}
		out[name] = id
	}
	return out, rows.Err()
}

// SetServerKeyID records the identifier of a key. An empty id records that
// a new key is about to be created: whatever key the next start finds then
// differs from it.
func (s *Store) SetServerKeyID(ctx context.Context, name, id string, now time.Time) error {
	_, err := s.exec(ctx, `INSERT INTO server_keys (name, key_id, updated_at) VALUES (?,?,?)
		ON CONFLICT (name) DO UPDATE SET key_id=excluded.key_id, updated_at=excluded.updated_at`, name, id, tv(now))
	return err
}

// RevokeAllSessions ends every session of every user, as an admin
// deauthorize does for one (accounts.SaveWithNewStamp): a new security stamp
// per user, which fails every access token and stamp-bound link issued
// before; every refresh token; every remembered two-step login device; every
// login-with-device request, pending or approved; every pending e-mail
// change; and every SSO login that has passed the provider but not yet been
// exchanged for tokens. It returns
// the ids of the users whose stamp changed.
//
// Each user gets one narrow UPDATE of the stamp columns that also bumps
// row_version, so a request that loaded the user before cannot write the
// old stamp back (store.UpdateUser answers ErrStale). Run it inside Tx; it
// opens one otherwise.
func (s *Store) RevokeAllSessions(ctx context.Context, now time.Time) ([]string, error) {
	var ids []string
	err := s.Tx(ctx, func(tx *Store) error {
		var err error
		if ids, err = tx.userIDs(ctx); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := tx.exec(ctx, `UPDATE users SET security_stamp=?, stamp_exception=NULL, updated_at=?,
				email_new=NULL, email_new_token=NULL, email_new_token_expires_at=NULL,
				row_version=row_version+1 WHERE uuid=?`, crypto.NewUUID(), tv(now), id); err != nil {
				return fmt.Errorf("new security stamp: %w", err)
			}
		}
		for _, q := range []string{
			`UPDATE devices SET refresh_token='', refresh_token_prev='', refresh_expires_at=NULL, twofactor_remember=NULL`,
			`DELETE FROM auth_requests`,
			`DELETE FROM sso_auth`,
		} {
			if _, err := tx.exec(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("revoke all sessions: %w", err)
	}
	return ids, nil
}

// userIDs returns the id of every user. The rows are read to the end before
// the caller writes: PostgreSQL cannot run a statement on a connection that
// still streams a result.
func (s *Store) userIDs(ctx context.Context) ([]string, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT uuid FROM users ORDER BY uuid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
