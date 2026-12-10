package store

import (
	"context"
	"fmt"
	"time"

	"github.com/JanWelker/wardend/internal/model"
)

const emergencyCols = `uuid, grantor_uuid, grantee_uuid, email, key_encrypted, atype, status, wait_time_days,
	recovery_initiated_at, last_notification_at, updated_at, created_at`

func scanEmergency(r rowScanner) (*model.EmergencyAccess, error) {
	e := &model.EmergencyAccess{}
	err := r.Scan(&e.ID, &e.GrantorID, &e.GranteeID, &e.Email, &e.KeyEncrypted, &e.Type, &e.Status, &e.WaitTimeDays,
		nts(&e.RecoveryInitiatedAt), nts(&e.LastNotificationAt), ts(&e.UpdatedAt), ts(&e.CreatedAt))
	if err != nil {
		return nil, notFound(err)
	}
	return e, nil
}

// CreateEmergencyAccess inserts e.
func (s *Store) CreateEmergencyAccess(ctx context.Context, e *model.EmergencyAccess) error {
	_, err := s.exec(ctx, `INSERT INTO emergency_access (`+emergencyCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.GrantorID, e.GranteeID, e.Email, e.KeyEncrypted, e.Type, e.Status, e.WaitTimeDays,
		ntv(e.RecoveryInitiatedAt), ntv(e.LastNotificationAt), tv(e.UpdatedAt), tv(e.CreatedAt))
	if err != nil {
		return fmt.Errorf("create emergency access: %w", err)
	}
	return nil
}

// SaveEmergencyAccessIf writes every mutable column of e, but only while the
// row is still in fromStatus. It reports whether the row was changed, so two
// concurrent transitions (grantor rejects while the timeout job approves)
// cannot both win. Callers set e.UpdatedAt.
func (s *Store) SaveEmergencyAccessIf(ctx context.Context, e *model.EmergencyAccess, fromStatus int) (bool, error) {
	n, err := s.exec(ctx, `UPDATE emergency_access SET grantee_uuid=?, email=?, key_encrypted=?, atype=?, status=?,
		wait_time_days=?, recovery_initiated_at=?, last_notification_at=?, updated_at=? WHERE uuid=? AND status=?`,
		e.GranteeID, e.Email, e.KeyEncrypted, e.Type, e.Status, e.WaitTimeDays, ntv(e.RecoveryInitiatedAt),
		ntv(e.LastNotificationAt), tv(e.UpdatedAt), e.ID, fromStatus)
	if err != nil {
		return false, fmt.Errorf("save emergency access: %w", err)
	}
	return n == 1, nil
}

// SetEmergencyLastNotification records the reminder date of a recovery that is
// still initiated; nothing else is written, so a concurrent approval is kept.
func (s *Store) SetEmergencyLastNotification(ctx context.Context, id string, at time.Time, initiatedStatus int) (bool, error) {
	n, err := s.exec(ctx, `UPDATE emergency_access SET last_notification_at=?, updated_at=? WHERE uuid=? AND status=?`,
		tv(at), tv(at), id, initiatedStatus)
	return n == 1, err
}

// DeleteEmergencyAccess removes the row.
func (s *Store) DeleteEmergencyAccess(ctx context.Context, id string) error {
	_, err := s.exec(ctx, `DELETE FROM emergency_access WHERE uuid=?`, id)
	return err
}

// GetEmergencyAccessForGrantor returns the row only if userID is its grantor.
func (s *Store) GetEmergencyAccessForGrantor(ctx context.Context, id, userID string) (*model.EmergencyAccess, error) {
	return scanEmergency(s.q.QueryRowContext(ctx, `SELECT `+emergencyCols+` FROM emergency_access WHERE uuid=? AND grantor_uuid=?`, id, userID))
}

// GetEmergencyAccessForGrantee returns the row only if userID is its (linked) grantee.
func (s *Store) GetEmergencyAccessForGrantee(ctx context.Context, id, userID string) (*model.EmergencyAccess, error) {
	return scanEmergency(s.q.QueryRowContext(ctx, `SELECT `+emergencyCols+` FROM emergency_access WHERE uuid=? AND grantee_uuid=?`, id, userID))
}

// GetEmergencyAccessForInvitee returns the row only if it is still addressed
// to the (normalized) email, i.e. not yet linked to a grantee account.
func (s *Store) GetEmergencyAccessForInvitee(ctx context.Context, id, email string) (*model.EmergencyAccess, error) {
	return scanEmergency(s.q.QueryRowContext(ctx, `SELECT `+emergencyCols+` FROM emergency_access WHERE uuid=? AND email=?`, id, NormalizeEmail(email)))
}

// ListEmergencyByGrantor returns the grants the user made, oldest first.
func (s *Store) ListEmergencyByGrantor(ctx context.Context, userID string) ([]*model.EmergencyAccess, error) {
	return collect(ctx, s, scanEmergency, `SELECT `+emergencyCols+` FROM emergency_access WHERE grantor_uuid=? ORDER BY created_at, uuid`, userID)
}

// ListEmergencyByGrantee returns the grants made to the user.
func (s *Store) ListEmergencyByGrantee(ctx context.Context, userID string) ([]*model.EmergencyAccess, error) {
	return collect(ctx, s, scanEmergency, `SELECT `+emergencyCols+` FROM emergency_access WHERE grantee_uuid=? ORDER BY created_at, uuid`, userID)
}

// ListEmergencyInvitedByEmail returns the rows in status invited (0) addressed to email.
func (s *Store) ListEmergencyInvitedByEmail(ctx context.Context, email string) ([]*model.EmergencyAccess, error) {
	return collect(ctx, s, scanEmergency, `SELECT `+emergencyCols+` FROM emergency_access WHERE email=? AND status=0`, NormalizeEmail(email))
}

// FindEmergencyForPair returns an existing grant of grantorID to the grantee,
// matched by account id or by invited email.
func (s *Store) FindEmergencyForPair(ctx context.Context, grantorID, granteeID, email string) (*model.EmergencyAccess, error) {
	return scanEmergency(s.q.QueryRowContext(ctx, `SELECT `+emergencyCols+` FROM emergency_access
		WHERE grantor_uuid=? AND (grantee_uuid=? OR email=?) LIMIT 1`, grantorID, granteeID, NormalizeEmail(email)))
}

// ListEmergencyRecoveriesInitiated returns every grant waiting for its wait time (status 3).
func (s *Store) ListEmergencyRecoveriesInitiated(ctx context.Context) ([]*model.EmergencyAccess, error) {
	return collect(ctx, s, scanEmergency, `SELECT `+emergencyCols+` FROM emergency_access
		WHERE status=3 AND recovery_initiated_at IS NOT NULL`)
}

// HasEmergencyInvite reports whether an open emergency invitation exists for email.
func (s *Store) HasEmergencyInvite(ctx context.Context, email string) (bool, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM emergency_access WHERE email=? AND status=0`, NormalizeEmail(email)).Scan(&n)
	return n > 0, err
}

// DeleteTwoFactorOfUser removes every 2FA provider and pending incomplete
// login of the user (used when an emergency takeover resets the account).
func (s *Store) DeleteTwoFactorOfUser(ctx context.Context, userID string) error {
	if _, err := s.exec(ctx, `DELETE FROM twofactor WHERE user_uuid=?`, userID); err != nil {
		return err
	}
	_, err := s.exec(ctx, `DELETE FROM twofactor_incomplete WHERE user_uuid=?`, userID)
	return err
}

// DeleteNonOwnerMemberships removes the user from every organization where
// they are not an owner, in any membership state.
func (s *Store) DeleteNonOwnerMemberships(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, `DELETE FROM users_organizations WHERE user_uuid=? AND atype<>?`, userID, model.MembershipOwner)
	return err
}
