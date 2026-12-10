package store

import (
	"context"
	"fmt"
	"time"
)

// This file is owned by the vault module: the queries of the user key
// rotation, which re-wraps data owned by other modules (sends, emergency
// access, memberships, trusted devices, passkeys). They only touch the
// key columns, always scoped to the rotating user, and run in the rotation
// transaction.

// VaultRotationOrg is an organization the user enrolled in account recovery.
type VaultRotationOrg struct {
	OrgID     string
	Name      string
	PublicKey string
}

// VaultRotationOrgs returns the memberships of the user that hold an
// account recovery key, with the organization's public key.
func (s *Store) VaultRotationOrgs(ctx context.Context, userID string) ([]VaultRotationOrg, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT o.uuid, o.name, COALESCE(o.public_key, '') FROM users_organizations uo
		JOIN organizations o ON o.uuid=uo.org_uuid WHERE uo.user_uuid=? AND uo.reset_password_key IS NOT NULL`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VaultRotationOrg
	for rows.Next() {
		var o VaultRotationOrg
		if err := rows.Scan(&o.OrgID, &o.Name, &o.PublicKey); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// VaultRotationEmergency is an emergency access grant holding a copy of the user key.
type VaultRotationEmergency struct {
	ID           string
	GranteeID    string
	GranteeName  string
	GranteeEmail string
	PublicKey    *string
}

// VaultRotationEmergencies returns the confirmed (or further) emergency
// access grants of the grantor that hold a wrapped key.
func (s *Store) VaultRotationEmergencies(ctx context.Context, grantorID string) ([]VaultRotationEmergency, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT ea.uuid, COALESCE(ea.grantee_uuid, ''), COALESCE(u.name, ''),
		COALESCE(u.email, ''), u.public_key FROM emergency_access ea LEFT JOIN users u ON u.uuid=ea.grantee_uuid
		WHERE ea.grantor_uuid=? AND ea.status>=2 AND ea.key_encrypted IS NOT NULL`, grantorID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VaultRotationEmergency
	for rows.Next() {
		var e VaultRotationEmergency
		if err := rows.Scan(&e.ID, &e.GranteeID, &e.GranteeName, &e.GranteeEmail, &e.PublicKey); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// VaultSendIDs returns the ids of the user's sends.
func (s *Store) VaultSendIDs(ctx context.Context, userID string) ([]string, error) {
	return vaultStrings(ctx, s, `SELECT uuid FROM sends WHERE user_uuid=?`, userID)
}

func vaultExpectOne(n int64, err error, what string) error {
	if err != nil {
		return fmt.Errorf("rotate %s: %w", what, err)
	}
	if n != 1 {
		return fmt.Errorf("rotate %s: %w", what, ErrNotFound)
	}
	return nil
}

// VaultRotateSendKey replaces the key of the user's send.
func (s *Store) VaultRotateSendKey(ctx context.Context, userID, sendID, key string, now time.Time) error {
	n, err := s.exec(ctx, `UPDATE sends SET akey=?, revision_date=? WHERE uuid=? AND user_uuid=?`, key, tv(now), sendID, userID)
	return vaultExpectOne(n, err, "send")
}

// VaultRotateEmergencyKey replaces the wrapped key of the grantor's emergency access grant.
func (s *Store) VaultRotateEmergencyKey(ctx context.Context, grantorID, id, key string, now time.Time) error {
	n, err := s.exec(ctx, `UPDATE emergency_access SET key_encrypted=?, updated_at=? WHERE uuid=? AND grantor_uuid=?`,
		key, tv(now), id, grantorID)
	return vaultExpectOne(n, err, "emergency access")
}

// VaultRotateResetPasswordKey replaces the account recovery key of the user's membership.
func (s *Store) VaultRotateResetPasswordKey(ctx context.Context, userID, orgID, key string) error {
	n, err := s.exec(ctx, `UPDATE users_organizations SET reset_password_key=? WHERE org_uuid=? AND user_uuid=?`,
		key, orgID, userID)
	return vaultExpectOne(n, err, "account recovery key")
}

// VaultRotateDeviceKeys replaces the trusted-device keys of the user's device.
func (s *Store) VaultRotateDeviceKeys(ctx context.Context, userID, deviceID, userKey, publicKey string, now time.Time) error {
	n, err := s.exec(ctx, `UPDATE devices SET encrypted_user_key=?, encrypted_public_key=?, updated_at=?
		WHERE uuid=? AND user_uuid=?`, userKey, publicKey, tv(now), deviceID, userID)
	return vaultExpectOne(n, err, "device keys")
}
