package store

import (
	"context"
	"fmt"
	"time"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
)

// This file is owned by the orgs module. The identity module uses
// GetOrgAPIKey for the client_credentials grant.

// GetOrgAPIKey returns the API key row (type 0, the default key) of an organization.
func (s *Store) GetOrgAPIKey(ctx context.Context, orgID string) (*model.OrganizationAPIKey, error) {
	k := &model.OrganizationAPIKey{}
	err := s.q.QueryRowContext(ctx, `SELECT uuid, org_uuid, atype, api_key, revision_date FROM organization_api_key
		WHERE org_uuid=? AND atype=0`, orgID).Scan(&k.ID, &k.OrgID, &k.Type, &k.APIKeyHash, ts(&k.RevisionDate))
	if err != nil {
		return nil, notFound(err)
	}
	return k, nil
}

// SetOrgAPIKey stores a new default API key (its SHA-256 hash) for the
// organization, replacing any existing one.
//
// The row gets a fresh id each time. Organization access tokens carry the
// key row id as subject, so tokens issued for the previous key stop working
// as soon as the key is rotated (upstream keeps the id and old tokens stay
// valid until they expire).
func (s *Store) SetOrgAPIKey(ctx context.Context, orgID, keyHash string, now time.Time) (*model.OrganizationAPIKey, error) {
	k := &model.OrganizationAPIKey{ID: crypto.NewUUID(), OrgID: orgID, Type: 0, APIKeyHash: keyHash, RevisionDate: now}
	err := s.Tx(ctx, func(tx *Store) error {
		if _, err := tx.exec(ctx, `DELETE FROM organization_api_key WHERE org_uuid=? AND atype=0`, orgID); err != nil {
			return err
		}
		_, err := tx.exec(ctx, `INSERT INTO organization_api_key (uuid, org_uuid, atype, api_key, revision_date)
			VALUES (?,?,?,?,?)`, k.ID, k.OrgID, k.Type, k.APIKeyHash, tv(k.RevisionDate))
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("set org api key: %w", err)
	}
	return k, nil
}
