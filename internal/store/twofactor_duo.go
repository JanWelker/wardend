package store

import (
	"context"
	"fmt"

	"github.com/JanWelker/wardend/internal/model"
)

// Duo Universal Prompt contexts (twofactor_duo_ctx). The state and nonce
// columns hold hashes computed by the twofactor module, never the values
// sent to Duo.

// maxDuoContextsPerUser bounds pending Duo logins per account; older ones
// are dropped when a new one is saved.
const maxDuoContextsPerUser = 10

// SaveDuoContext stores a pending Duo login and drops the oldest pending
// ones of the same account beyond maxDuoContextsPerUser.
func (s *Store) SaveDuoContext(ctx context.Context, c *model.TwoFactorDuoContext) error {
	return s.Tx(ctx, func(tx *Store) error {
		if _, err := tx.exec(ctx, `INSERT INTO twofactor_duo_ctx (state, user_email, nonce, exp) VALUES (?,?,?,?)`,
			c.State, c.UserEmail, c.Nonce, c.Exp); err != nil {
			return fmt.Errorf("save duo context: %w", err)
		}
		_, err := tx.exec(ctx, `DELETE FROM twofactor_duo_ctx WHERE user_email=? AND state NOT IN
			(SELECT state FROM twofactor_duo_ctx WHERE user_email=? ORDER BY exp DESC, state LIMIT ?)`,
			c.UserEmail, c.UserEmail, maxDuoContextsPerUser)
		return err
	})
}

// TakeDuoContext deletes and returns the context with the given state hash,
// so a state can be used once only. ErrNotFound when there is none.
func (s *Store) TakeDuoContext(ctx context.Context, stateHash string) (*model.TwoFactorDuoContext, error) {
	c := &model.TwoFactorDuoContext{}
	err := s.q.QueryRowContext(ctx, `DELETE FROM twofactor_duo_ctx WHERE state=? RETURNING state, user_email, nonce, exp`,
		stateHash).Scan(&c.State, &c.UserEmail, &c.Nonce, &c.Exp)
	if err != nil {
		return nil, notFound(err)
	}
	return c, nil
}

// PurgeDuoContexts deletes contexts that expired before now (unix seconds).
func (s *Store) PurgeDuoContexts(ctx context.Context, now int64) error {
	_, err := s.exec(ctx, `DELETE FROM twofactor_duo_ctx WHERE exp<?`, now)
	return err
}
