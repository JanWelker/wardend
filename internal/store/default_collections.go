package store

import (
	"context"
	"fmt"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
)

// This file is owned by the orgs module.

// policyDataOwnership is the organization data ownership policy
// (app.PolicyPersonalOwnership), the one that makes the clients put every
// item into an organization collection.
const policyDataOwnership = 5

// CreateDefaultCollections gives each of userIDs a "My Items" collection of
// organization orgID, named name (the encrypted name the client chose), with
// the member as its only user and manager. The state is decided inside the
// transaction, so a policy turned off or a membership revoked meanwhile wins:
// a user gets one only while their membership is confirmed, below Admin, and
// the organization's data ownership policy is enabled, and never a second one.
// It returns the users whose collection was created.
func (s *Store) CreateDefaultCollections(ctx context.Context, orgID, name string, userIDs []string) ([]string, error) {
	var created []string
	err := s.Tx(ctx, func(tx *Store) error {
		created = created[:0]
		var on bool
		if err := tx.q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM org_policies
			WHERE org_uuid=? AND atype=? AND enabled=?)`, orgID, policyDataOwnership, true).Scan(&on); err != nil {
			return fmt.Errorf("read data ownership policy: %w", err)
		}
		if !on {
			return nil
		}
		for _, uid := range userIDs {
			var eligible, has bool
			if err := tx.q.QueryRowContext(ctx, `SELECT
				EXISTS (SELECT 1 FROM users_organizations WHERE org_uuid=? AND user_uuid=? AND status=? AND atype>?),
				EXISTS (SELECT 1 FROM collections WHERE org_uuid=? AND default_user_uuid=?)`,
				orgID, uid, model.MembershipConfirmed, model.MembershipAdmin, orgID, uid).Scan(&eligible, &has); err != nil {
				return fmt.Errorf("read default collection state: %w", err)
			}
			if !eligible || has {
				continue
			}
			c := &model.Collection{ID: crypto.NewUUID(), OrgID: orgID, Name: name, DefaultUserID: &uid}
			if err := tx.CreateCollection(ctx, c); err != nil {
				return err
			}
			if err := tx.UpsertCollectionUser(ctx, &model.CollectionUser{UserID: uid, CollectionID: c.ID, Manage: true}); err != nil {
				return err
			}
			created = append(created, uid)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}
