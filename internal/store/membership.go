package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/JanWelker/wardend/internal/model"
)

// This file is owned by the orgs module: memberships (users_organizations).

const memberCols = `uuid, user_uuid, org_uuid, invited_by_email, access_all, akey, status, atype,
	reset_password_key, external_id, manage_users, manage_groups, manage_policies, create_new_collections,
	edit_any_collection, delete_any_collection, access_event_logs, access_import_export, access_reports,
	manage_reset_password, v2_upgrade_token`

// memberColsM is memberCols qualified with the alias m.
const memberColsM = `m.uuid, m.user_uuid, m.org_uuid, m.invited_by_email, m.access_all, m.akey, m.status, m.atype,
	m.reset_password_key, m.external_id, m.manage_users, m.manage_groups, m.manage_policies, m.create_new_collections,
	m.edit_any_collection, m.delete_any_collection, m.access_event_logs, m.access_import_export, m.access_reports,
	m.manage_reset_password, m.v2_upgrade_token`

func scanMembership(r rowScanner) (*model.Membership, error) {
	m := &model.Membership{}
	err := r.Scan(&m.ID, &m.UserID, &m.OrgID, &m.InvitedByEmail, &m.AccessAll, &m.AKey, &m.Status, &m.Type,
		&m.ResetPasswordKey, &m.ExternalID, &m.ManageUsers, &m.ManageGroups, &m.ManagePolicies,
		&m.CreateNewCollections, &m.EditAnyCollection, &m.DeleteAnyCollection, &m.AccessEventLogs,
		&m.AccessImportExport, &m.AccessReports, &m.ManageResetPassword, &m.V2UpgradeToken)
	if err != nil {
		return nil, notFound(err)
	}
	return m, nil
}

func memberArgs(m *model.Membership) []any {
	return []any{m.ID, m.UserID, m.OrgID, m.InvitedByEmail, m.AccessAll, m.AKey, m.Status, m.Type,
		m.ResetPasswordKey, m.ExternalID, m.ManageUsers, m.ManageGroups, m.ManagePolicies, m.CreateNewCollections,
		m.EditAnyCollection, m.DeleteAnyCollection, m.AccessEventLogs, m.AccessImportExport, m.AccessReports,
		m.ManageResetPassword, m.V2UpgradeToken}
}

// CreateMembership inserts m. ErrConflict when the user is already a member.
// Direct collection assignments left over from an earlier membership of the
// same user in the same organization (users_collections is keyed by user, not
// by membership) are removed first, so a new membership never silently
// inherits stale grants. Callers add the new assignments afterwards.
func (s *Store) CreateMembership(ctx context.Context, m *model.Membership) error {
	return s.Tx(ctx, func(tx *Store) error {
		if _, err := tx.exec(ctx, `DELETE FROM users_collections WHERE user_uuid=? AND collection_uuid IN
			(SELECT uuid FROM collections WHERE org_uuid=?)
			AND NOT EXISTS (SELECT 1 FROM users_organizations WHERE user_uuid=? AND org_uuid=?)`,
			m.UserID, m.OrgID, m.UserID, m.OrgID); err != nil {
			// The NOT EXISTS keeps a live member's grants when the insert below
			// fails with ErrConflict inside a caller's transaction.
			return fmt.Errorf("clear stale collection assignments: %w", err)
		}
		if _, err := tx.exec(ctx, `INSERT INTO users_organizations (`+memberCols+`)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, memberArgs(m)...); err != nil {
			return fmt.Errorf("create membership: %w", err)
		}
		return nil
	})
}

// Membership state changes. There is deliberately no full-row save: a
// handler loads the row, decides (role checks, policy checks, a slow password
// check) and only then writes. Writing the whole loaded row back would undo
// whatever another request changed in between, e.g. a revoke or a demotion.
// Each change below writes only its own columns and is guarded by the status
// and role the caller's decision was based on. They return false, and change
// nothing, when the row no longer matches the guard; callers answer with a
// conflict.

// AcceptMembership moves an invited membership of role atype to accepted.
// invitedBy is filled in only when the row has none; resetKey, when not nil,
// enrols the member in account recovery.
func (s *Store) AcceptMembership(ctx context.Context, id, orgID string, atype int, invitedBy, resetKey *string) (bool, error) {
	n, err := s.exec(ctx, `UPDATE users_organizations SET status=?,
		invited_by_email=COALESCE(invited_by_email, ?), reset_password_key=COALESCE(?, reset_password_key)
		WHERE uuid=? AND org_uuid=? AND status=? AND atype=?`,
		model.MembershipAccepted, invitedBy, resetKey, id, orgID, model.MembershipInvited, atype)
	if err != nil {
		return false, fmt.Errorf("accept membership: %w", err)
	}
	return n == 1, nil
}

// ConfirmMembership moves an accepted membership of role atype to confirmed
// and stores the organization key wrapped for the member.
func (s *Store) ConfirmMembership(ctx context.Context, id, orgID string, atype int, akey string) (bool, error) {
	n, err := s.exec(ctx, `UPDATE users_organizations SET status=?, akey=?
		WHERE uuid=? AND org_uuid=? AND status=? AND atype=?`,
		model.MembershipConfirmed, akey, id, orgID, model.MembershipAccepted, atype)
	if err != nil {
		return false, fmt.Errorf("confirm membership: %w", err)
	}
	return n == 1, nil
}

// RestoreMembership moves a revoked membership of role atype back to status
// to, which must be what RestoredStatus returned for it: a row revoked again
// from a different status in between does not match.
func (s *Store) RestoreMembership(ctx context.Context, id, orgID string, atype, to int) (bool, error) {
	n, err := s.exec(ctx, `UPDATE users_organizations SET status=?, status_before_revoke=NULL
		WHERE uuid=? AND org_uuid=? AND status=? AND atype=?
		AND COALESCE(status_before_revoke, CASE WHEN akey<>'' THEN 2 ELSE 0 END)=?`,
		to, id, orgID, model.MembershipRevoked, atype, to)
	if err != nil {
		return false, fmt.Errorf("restore membership: %w", err)
	}
	return n == 1, nil
}

// SetMembershipResetKey enrols (key set) or withdraws (key nil) the member
// from account recovery, provided the membership still has status.
func (s *Store) SetMembershipResetKey(ctx context.Context, id, orgID string, status int, key *string) (bool, error) {
	n, err := s.exec(ctx, `UPDATE users_organizations SET reset_password_key=?, v2_upgrade_token=NULL
		WHERE uuid=? AND org_uuid=? AND status=?`, key, id, orgID, status)
	if err != nil {
		return false, fmt.Errorf("set membership reset key: %w", err)
	}
	return n == 1, nil
}

// SetMembershipRole writes the role, access_all and the Custom permissions
// of m, provided the row still has fromStatus and fromType.
func (s *Store) SetMembershipRole(ctx context.Context, m *model.Membership, fromStatus, fromType int) (bool, error) {
	n, err := s.exec(ctx, `UPDATE users_organizations SET atype=?, access_all=?, manage_users=?, manage_groups=?,
		manage_policies=?, create_new_collections=?, edit_any_collection=?, delete_any_collection=?,
		access_event_logs=?, access_import_export=?, access_reports=?, manage_reset_password=?
		WHERE uuid=? AND org_uuid=? AND status=? AND atype=?`,
		m.Type, m.AccessAll, m.ManageUsers, m.ManageGroups, m.ManagePolicies, m.CreateNewCollections,
		m.EditAnyCollection, m.DeleteAnyCollection, m.AccessEventLogs, m.AccessImportExport, m.AccessReports,
		m.ManageResetPassword, m.ID, m.OrgID, fromStatus, fromType)
	if err != nil {
		return false, fmt.Errorf("set membership role: %w", err)
	}
	return n == 1, nil
}

// SetMembershipExternalID sets the directory id of the membership.
func (s *Store) SetMembershipExternalID(ctx context.Context, id, orgID, externalID string) error {
	n, err := s.exec(ctx, `UPDATE users_organizations SET external_id=? WHERE uuid=? AND org_uuid=?`,
		externalID, id, orgID)
	if err != nil {
		return fmt.Errorf("set membership external id: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetMembership returns the membership id of organization orgID.
func (s *Store) GetMembership(ctx context.Context, id, orgID string) (*model.Membership, error) {
	return scanMembership(s.q.QueryRowContext(ctx, `SELECT `+memberCols+` FROM users_organizations
		WHERE uuid=? AND org_uuid=?`, id, orgID))
}

// GetMembershipByUser returns the membership of userID in orgID.
func (s *Store) GetMembershipByUser(ctx context.Context, userID, orgID string) (*model.Membership, error) {
	return scanMembership(s.q.QueryRowContext(ctx, `SELECT `+memberCols+` FROM users_organizations
		WHERE user_uuid=? AND org_uuid=?`, userID, orgID))
}

// GetMembershipByEmail returns the membership of the user with email in orgID.
func (s *Store) GetMembershipByEmail(ctx context.Context, email, orgID string) (*model.Membership, error) {
	return scanMembership(s.q.QueryRowContext(ctx, `SELECT `+memberColsM+` FROM users_organizations m
		JOIN users u ON u.uuid = m.user_uuid WHERE u.email=? AND m.org_uuid=?`, NormalizeEmail(email), orgID))
}

// GetMembershipByExternalID returns the membership with externalID in orgID.
func (s *Store) GetMembershipByExternalID(ctx context.Context, externalID, orgID string) (*model.Membership, error) {
	return scanMembership(s.q.QueryRowContext(ctx, `SELECT `+memberCols+` FROM users_organizations
		WHERE external_id=? AND org_uuid=? LIMIT 1`, externalID, orgID))
}

// ListOrgMemberships returns every membership of the organization.
func (s *Store) ListOrgMemberships(ctx context.Context, orgID string) ([]*model.Membership, error) {
	return collect(ctx, s, scanMembership, `SELECT `+memberColsM+` FROM users_organizations m
		JOIN users u ON u.uuid = m.user_uuid WHERE m.org_uuid=? ORDER BY u.email`, orgID)
}

// ListUserMemberships returns every membership of the user.
func (s *Store) ListUserMemberships(ctx context.Context, userID string) ([]*model.Membership, error) {
	return collect(ctx, s, scanMembership, `SELECT `+memberCols+` FROM users_organizations WHERE user_uuid=?`, userID)
}

// DeleteMembership removes the membership and the user's direct collection
// assignments in that organization (users_collections is keyed by user, so
// foreign keys cannot clean it up). Group assignments cascade.
func (s *Store) DeleteMembership(ctx context.Context, id, orgID string) error {
	return s.Tx(ctx, func(tx *Store) error {
		m, err := tx.GetMembership(ctx, id, orgID)
		if err != nil {
			return err
		}
		if _, err := tx.exec(ctx, `DELETE FROM users_collections WHERE user_uuid=? AND collection_uuid IN
			(SELECT uuid FROM collections WHERE org_uuid=?)`, m.UserID, orgID); err != nil {
			return fmt.Errorf("delete membership collections: %w", err)
		}
		if _, err := tx.exec(ctx, `DELETE FROM users_organizations WHERE uuid=? AND org_uuid=?`, id, orgID); err != nil {
			return fmt.Errorf("delete membership: %w", err)
		}
		return nil
	})
}

// DeleteMembershipFrom is DeleteMembership provided the row still has
// fromStatus and fromType, the values the decision to remove was based on.
// False (and nothing deleted) when it has changed or is gone.
func (s *Store) DeleteMembershipFrom(ctx context.Context, id, orgID string, fromStatus, fromType int) (bool, error) {
	var ok bool
	err := s.Tx(ctx, func(tx *Store) error {
		m, err := tx.GetMembership(ctx, id, orgID)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if m.Status != fromStatus || m.Type != fromType {
			return nil
		}
		if err := tx.DeleteMembership(ctx, id, orgID); err != nil {
			return err
		}
		ok = true
		return nil
	})
	return ok, err
}

// CountConfirmedOwners returns the number of confirmed owners of orgID.
func (s *Store) CountConfirmedOwners(ctx context.Context, orgID string) (int, error) {
	return queryInt(ctx, s, `SELECT COUNT(*) FROM users_organizations WHERE org_uuid=? AND atype=? AND status=?`,
		orgID, model.MembershipOwner, model.MembershipConfirmed)
}

// CountOtherMemberships counts the user's memberships outside excludeOrg that
// were accepted or confirmed. With includeRevoked, revoked memberships that
// had been accepted or confirmed before count too.
func (s *Store) CountOtherMemberships(ctx context.Context, userID, excludeOrg string, includeRevoked bool) (int, error) {
	q := `SELECT COUNT(*) FROM users_organizations WHERE user_uuid=? AND org_uuid<>? AND (status IN (1,2)`
	if includeRevoked {
		q += ` OR (status=-1 AND COALESCE(status_before_revoke, 1) IN (1,2))`
	}
	return queryInt(ctx, s, q+`)`, userID, excludeOrg)
}

// RevokeMembership sets the status to revoked, remembering the previous one,
// provided the row still has fromStatus and fromType, the values the decision
// to revoke was based on. False when it was already revoked or has changed.
func (s *Store) RevokeMembership(ctx context.Context, id, orgID string, fromStatus, fromType int) (bool, error) {
	if fromStatus == model.MembershipRevoked {
		return false, nil
	}
	n, err := s.exec(ctx, `UPDATE users_organizations SET status_before_revoke=status, status=-1
		WHERE uuid=? AND org_uuid=? AND status=? AND atype=?`, id, orgID, fromStatus, fromType)
	return n == 1, err
}

// RestoredStatus returns the status a revoked membership returns to: the one
// it had when revoked, or (for rows revoked before that was recorded)
// confirmed when it holds a key and invited otherwise.
func (s *Store) RestoredStatus(ctx context.Context, id, orgID string) (int, error) {
	return queryInt(ctx, s, `SELECT COALESCE(status_before_revoke, CASE WHEN akey<>'' THEN 2 ELSE 0 END)
		FROM users_organizations WHERE uuid=? AND org_uuid=?`, id, orgID)
}

// AcceptInvitedMemberships moves every invited membership of the user to
// accepted and returns the ones it changed.
func (s *Store) AcceptInvitedMemberships(ctx context.Context, userID string) ([]*model.Membership, error) {
	var out []*model.Membership
	err := s.Tx(ctx, func(tx *Store) error {
		ms, err := collect(ctx, tx, scanMembership, `SELECT `+memberCols+` FROM users_organizations
			WHERE user_uuid=? AND status=0`, userID)
		if err != nil {
			return err
		}
		if _, err := tx.exec(ctx, `UPDATE users_organizations SET status=1 WHERE user_uuid=? AND status=0`, userID); err != nil {
			return err
		}
		for _, m := range ms {
			m.Status = model.MembershipAccepted
		}
		out = ms
		return nil
	})
	return out, err
}

// CountInvitedMemberships returns the user's memberships still waiting for acceptance.
func (s *Store) CountInvitedMemberships(ctx context.Context, userID string) (int, error) {
	return queryInt(ctx, s, `SELECT COUNT(*) FROM users_organizations WHERE user_uuid=? AND status=0`, userID)
}

// OrgMemberUserIDs returns the user ids of every membership of the organization.
func (s *Store) OrgMemberUserIDs(ctx context.Context, orgID string) ([]string, error) {
	return queryStrings(ctx, s, `SELECT user_uuid FROM users_organizations WHERE org_uuid=?`, orgID)
}
