package store

import (
	"context"
	"fmt"

	"github.com/JanWelker/wardend/internal/model"
)

// This file is owned by the orgs module.

const orgCols = `uuid, name, billing_email, private_key, public_key, key_id`

func scanOrg(r rowScanner) (*model.Organization, error) {
	o := &model.Organization{}
	if err := r.Scan(&o.ID, &o.Name, &o.BillingEmail, &o.PrivateKey, &o.PublicKey, &o.KeyID); err != nil {
		return nil, notFound(err)
	}
	return o, nil
}

// CreateOrganization inserts o.
func (s *Store) CreateOrganization(ctx context.Context, o *model.Organization) error {
	_, err := s.exec(ctx, `INSERT INTO organizations (`+orgCols+`) VALUES (?,?,?,?,?,?)`,
		o.ID, o.Name, o.BillingEmail, o.PrivateKey, o.PublicKey, o.KeyID)
	if err != nil {
		return fmt.Errorf("create organization: %w", err)
	}
	return nil
}

// GetOrganization returns the organization with id.
func (s *Store) GetOrganization(ctx context.Context, id string) (*model.Organization, error) {
	return scanOrg(s.q.QueryRowContext(ctx, `SELECT `+orgCols+` FROM organizations WHERE uuid=?`, id))
}

// ListOrganizations returns every organization ordered by name.
func (s *Store) ListOrganizations(ctx context.Context) ([]*model.Organization, error) {
	return collect(ctx, s, scanOrg, `SELECT `+orgCols+` FROM organizations ORDER BY name`)
}

// UpdateOrganization writes name and billing email, nothing else: the key
// pair is only written by SetOrganizationKeys and key_id by
// SetOrganizationKeyID, so a stale copy of the row cannot revert them.
func (s *Store) UpdateOrganization(ctx context.Context, o *model.Organization) error {
	n, err := s.exec(ctx, `UPDATE organizations SET name=?, billing_email=? WHERE uuid=?`,
		o.Name, o.BillingEmail, o.ID)
	if err != nil {
		return fmt.Errorf("update organization: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetOrganizationKeys stores the organization's key pair, once. The guard is
// part of the UPDATE, so of any number of parallel callers exactly one wins;
// the others get ErrConflict. A key pair is never replaced: that would cut
// off every account recovery key wrapped with the old public key.
func (s *Store) SetOrganizationKeys(ctx context.Context, orgID, privateKey, publicKey string) error {
	n, err := s.exec(ctx, `UPDATE organizations SET private_key=?, public_key=?
		WHERE uuid=? AND private_key IS NULL AND public_key IS NULL`, privateKey, publicKey, orgID)
	if err != nil {
		return fmt.Errorf("set organization keys: %w", err)
	}
	if n == 0 {
		return ErrConflict
	}
	return nil
}

// SetOrganizationKeyID records the organization key id while none is
// recorded and reports whether it did.
func (s *Store) SetOrganizationKeyID(ctx context.Context, orgID, keyID string) (bool, error) {
	n, err := s.exec(ctx, `UPDATE organizations SET key_id=? WHERE uuid=? AND key_id IS NULL`, keyID, orgID)
	return n == 1, err
}

// DeleteOrganization deletes the organization in one transaction: its
// ciphers and, through foreign keys, their attachment rows, its memberships,
// collections (with their user, group and cipher assignments), groups,
// policies and API key. Events are kept (they have no foreign keys) until
// retention removes them.
//
// It returns the ids of the deleted ciphers that had attachments, whose
// files the caller removes after the commit, and the user ids of every
// former member (whatever their status), whose clients need to sync.
func (s *Store) DeleteOrganization(ctx context.Context, orgID string) (attachmentCipherIDs, memberUserIDs []string, err error) {
	err = s.Tx(ctx, func(tx *Store) error {
		var err error
		if attachmentCipherIDs, err = tx.CipherIDsWithAttachments(ctx, "", orgID); err != nil {
			return fmt.Errorf("list organization attachments: %w", err)
		}
		if memberUserIDs, err = tx.OrgMemberUserIDs(ctx, orgID); err != nil {
			return fmt.Errorf("list organization members: %w", err)
		}
		if _, err := tx.exec(ctx, `DELETE FROM ciphers WHERE organization_uuid=?`, orgID); err != nil {
			return fmt.Errorf("delete organization ciphers: %w", err)
		}
		n, err := tx.exec(ctx, `DELETE FROM organizations WHERE uuid=?`, orgID)
		if err != nil {
			return fmt.Errorf("delete organization: %w", err)
		}
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return attachmentCipherIDs, memberUserIDs, nil
}

// queryStrings returns the single text column of every row.
func queryStrings(ctx context.Context, s *Store, query string, args ...any) ([]string, error) {
	rows, err := s.q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// queryInt returns a single integer.
func queryInt(ctx context.Context, s *Store, query string, args ...any) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, query, args...).Scan(&n)
	return n, err
}
