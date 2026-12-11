package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/JanWelker/wardend/internal/model"
)

const emergencyCols = `uuid, grantor_uuid, grantee_uuid, email, key_encrypted, atype, status, wait_time_days,
	recovery_initiated_at, last_notification_at, updated_at, created_at, armed_at, grantor_stamp`

// emergencyStampSQL is the grantor's current security stamp, for use inside
// statements on emergency_access.
const emergencyStampSQL = `(SELECT u.security_stamp FROM users u WHERE u.uuid=emergency_access.grantor_uuid)`

// emergencyArmedSQL holds when the cooling-off of the row ended before the
// cutoff (now minus the minimum delay) bound as its one argument. Rows
// without armed_at (never confirmed) are not held back by it.
func (s *Store) emergencyArmedSQL() string {
	return `(armed_at IS NULL OR ` + s.instant("armed_at") + ` <= ` + s.instant("?") + `)`
}

// emergencyStampOKSQL holds when the grantor did not rotate the security
// stamp since the row's last step forward.
const emergencyStampOKSQL = `(grantor_stamp IS NULL OR grantor_stamp = ` + emergencyStampSQL + `)`

func scanEmergency(r rowScanner) (*model.EmergencyAccess, error) {
	e := &model.EmergencyAccess{}
	err := r.Scan(&e.ID, &e.GrantorID, &e.GranteeID, &e.Email, &e.KeyEncrypted, &e.Type, &e.Status, &e.WaitTimeDays,
		nts(&e.RecoveryInitiatedAt), nts(&e.LastNotificationAt), ts(&e.UpdatedAt), ts(&e.CreatedAt),
		nts(&e.ArmedAt), &e.GrantorStamp)
	if err != nil {
		return nil, notFound(err)
	}
	return e, nil
}

// CreateEmergencyAccess inserts e.
func (s *Store) CreateEmergencyAccess(ctx context.Context, e *model.EmergencyAccess) error {
	_, err := s.exec(ctx, `INSERT INTO emergency_access (`+emergencyCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.GrantorID, e.GranteeID, e.Email, e.KeyEncrypted, e.Type, e.Status, e.WaitTimeDays,
		ntv(e.RecoveryInitiatedAt), ntv(e.LastNotificationAt), tv(e.UpdatedAt), tv(e.CreatedAt),
		ntv(e.ArmedAt), e.GrantorStamp)
	if err != nil {
		return fmt.Errorf("create emergency access: %w", err)
	}
	return nil
}

// Emergency access state transitions. Each one is a single narrow UPDATE that
// writes only the columns the transition changes and is guarded by the
// expected status plus every field the caller's decision was based on, so a
// stale in-memory row can never write back old values (a reverted type
// downgrade or an old recovery_initiated_at). RETURNING yields the row as it
// is now; ErrNotFound means the guard did not match (the state moved on).

func (s *Store) emergencyTransition(ctx context.Context, query string, args ...any) (*model.EmergencyAccess, error) {
	e, err := scanEmergency(s.q.QueryRowContext(ctx, query+` RETURNING `+emergencyCols, args...))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("emergency access transition: %w", err)
	}
	return e, err
}

// UpdateEmergencySettings is the grantor's edit of the access type and wait
// time while the row is still in fromStatus. key replaces key_encrypted when
// not nil. A confirmed grant that gains power (View becomes Takeover, or the
// wait time gets shorter) is armed again: its cooling-off starts over. A
// change to less power (Takeover to View: the takeover also yields the
// vault; a longer wait) is not held back. SQLite evaluates every SET
// expression against the row as it was before the UPDATE.
func (s *Store) UpdateEmergencySettings(ctx context.Context, id, grantorID string, fromStatus, typ, waitDays int, key *string, now time.Time) (*model.EmergencyAccess, error) {
	const gains = `status>=2 AND ((atype=0 AND ?=1) OR ? < wait_time_days)`
	return s.emergencyTransition(ctx, `UPDATE emergency_access SET
		armed_at=CASE WHEN `+gains+` THEN ? ELSE armed_at END,
		grantor_stamp=CASE WHEN `+gains+` THEN `+emergencyStampSQL+` ELSE grantor_stamp END,
		atype=?, wait_time_days=?, key_encrypted=COALESCE(?, key_encrypted), updated_at=?
		WHERE uuid=? AND grantor_uuid=? AND status=?`,
		typ, waitDays, tv(now), typ, waitDays, typ, waitDays, key, tv(now), id, grantorID, fromStatus)
}

// LinkEmergencyGrantee moves an invitation still addressed to email to
// Accepted (status 0 -> 1) for granteeID.
func (s *Store) LinkEmergencyGrantee(ctx context.Context, id, email, granteeID string, now time.Time) (*model.EmergencyAccess, error) {
	return s.emergencyTransition(ctx, `UPDATE emergency_access SET grantee_uuid=?, email=NULL, status=1, updated_at=?
		WHERE uuid=? AND status=0 AND grantee_uuid IS NULL AND email=?`, granteeID, tv(now), id, NormalizeEmail(email))
}

// ConfirmEmergencyAccess stores the grantee's encrypted key (status 1 -> 2)
// and arms the grant: its cooling-off starts now.
func (s *Store) ConfirmEmergencyAccess(ctx context.Context, id, grantorID, granteeID, key string, now time.Time) (*model.EmergencyAccess, error) {
	return s.emergencyTransition(ctx, `UPDATE emergency_access SET status=2, key_encrypted=?, email=NULL, updated_at=?,
		armed_at=?, grantor_stamp=`+emergencyStampSQL+`
		WHERE uuid=? AND grantor_uuid=? AND grantee_uuid=? AND status=1`, key, tv(now), tv(now), id, grantorID, granteeID)
}

// InitiateEmergencyRecovery starts the wait time (status 2 -> 3). During the
// cooling-off (armed after cutoff) it also requires that the grantor did not
// rotate the security stamp since confirming: such a confirmation is undone
// by SweepEmergencyStampChanges and must not be turned into a recovery that
// would then be keyed to the new stamp.
func (s *Store) InitiateEmergencyRecovery(ctx context.Context, id, granteeID string, minWait, maxWait int, cutoff, now time.Time) (*model.EmergencyAccess, error) {
	return s.emergencyTransition(ctx, `UPDATE emergency_access SET status=3, recovery_initiated_at=?,
		last_notification_at=?, updated_at=?, grantor_stamp=`+emergencyStampSQL+`
		WHERE uuid=? AND grantee_uuid=? AND status=2
		AND wait_time_days BETWEEN ? AND ? AND (`+s.emergencyArmedSQL()+` OR `+emergencyStampOKSQL+`)`,
		tv(now), tv(now), tv(now), id, granteeID, minWait, maxWait, tv(cutoff))
}

// ApproveEmergencyRecovery is the grantor's approval (status 3 -> 4), only
// once the cooling-off ended (armed at or before cutoff).
func (s *Store) ApproveEmergencyRecovery(ctx context.Context, id, grantorID string, cutoff, now time.Time) (*model.EmergencyAccess, error) {
	return s.emergencyTransition(ctx, `UPDATE emergency_access SET status=4, updated_at=?, grantor_stamp=`+emergencyStampSQL+`
		WHERE uuid=? AND grantor_uuid=? AND status=3 AND grantee_uuid IS NOT NULL AND `+s.emergencyArmedSQL(),
		tv(now), id, grantorID, tv(cutoff))
}

// RejectEmergencyRecovery sends an initiated or approved recovery back to
// Confirmed with a clean slate (status 3/4 -> 2).
func (s *Store) RejectEmergencyRecovery(ctx context.Context, id, grantorID string, fromStatus int, now time.Time) (*model.EmergencyAccess, error) {
	return s.emergencyTransition(ctx, `UPDATE emergency_access SET status=2, recovery_initiated_at=NULL,
		last_notification_at=NULL, updated_at=? WHERE uuid=? AND grantor_uuid=? AND status=? AND status IN (3,4)`,
		tv(now), id, grantorID, fromStatus)
}

// ApproveEmergencyTimedOut is the timeout job's approval (status 3 -> 4). The
// deadline is evaluated in SQL against the current row, and the access type,
// wait time and grantee the job looked at must still match, so a request that
// was rejected and initiated again, or downgraded meanwhile, is left alone.
// Timestamps are fixed-width UTC text (TimeFormat), which julianday (and
// PostgreSQL's timestamptz) parses.
// The cooling-off must have ended (armed at or before cutoff) and the grantor
// must not have rotated the security stamp since the request was initiated.
func (s *Store) ApproveEmergencyTimedOut(ctx context.Context, id, granteeID string, typ, waitDays int, cutoff, now time.Time) (*model.EmergencyAccess, error) {
	return s.emergencyTransition(ctx, `UPDATE emergency_access SET status=4, updated_at=?
		WHERE uuid=? AND status=3 AND grantee_uuid=? AND atype=? AND wait_time_days=?
		AND `+s.instant("recovery_initiated_at")+` IS NOT NULL
		AND `+s.instantPlusDays("recovery_initiated_at", "wait_time_days")+` <= `+s.instant("?")+`
		AND `+s.emergencyArmedSQL()+` AND `+emergencyStampOKSQL,
		tv(now), id, granteeID, typ, waitDays, tv(now), tv(cutoff))
}

// GetEmergencyApprovedGrant returns the row only while it is an approved
// grant of type typ for granteeID whose cooling-off ended (armed at or before
// cutoff) and whose grantor kept the security stamp. Used before every view
// or takeover and again inside the takeover transaction.
func (s *Store) GetEmergencyApprovedGrant(ctx context.Context, id, granteeID string, approved, typ int, cutoff time.Time) (*model.EmergencyAccess, error) {
	return scanEmergency(s.q.QueryRowContext(ctx, `SELECT `+emergencyCols+` FROM emergency_access
		WHERE uuid=? AND grantee_uuid=? AND status=? AND atype=? AND `+s.emergencyArmedSQL()+` AND `+emergencyStampOKSQL,
		id, granteeID, approved, typ, tv(cutoff)))
}

// SetEmergencyGrantorStamp records the grantor's new security stamp on an
// approved grant (the takeover rotates it itself and must not cancel its own
// grant).
func (s *Store) SetEmergencyGrantorStamp(ctx context.Context, id, stamp string, approved int) error {
	_, err := s.exec(ctx, `UPDATE emergency_access SET grantor_stamp=? WHERE uuid=? AND status=?`, stamp, id, approved)
	return err
}

// SweepEmergencyStampChanges reacts to grantors who rotated their security
// stamp (changed the password, deauthorized sessions, ...) since the last
// step of a grant:
//   - a grant still in its cooling-off (armed after cutoff), confirmed or
//     already with a recovery under way, goes back to Accepted without the
//     key: the grantor confirms again if they meant it (unconfirmed);
//   - any other initiated or approved recovery (status 3/4) goes back to
//     Confirmed, keyed to the new stamp so it is not swept again (cancelled).
//
// Both are single guarded UPDATEs; the rows returned are as they are now.
func (s *Store) SweepEmergencyStampChanges(ctx context.Context, cutoff, now time.Time) (cancelled, unconfirmed []*model.EmergencyAccess, err error) {
	unconfirmed, err = collect(ctx, s, scanEmergency, `UPDATE emergency_access SET status=1, key_encrypted=NULL,
		armed_at=NULL, grantor_stamp=NULL, recovery_initiated_at=NULL, last_notification_at=NULL, updated_at=?
		WHERE status IN (2,3,4) AND grantor_stamp IS NOT NULL AND grantor_stamp <> `+emergencyStampSQL+`
		AND armed_at IS NOT NULL AND `+s.instant("armed_at")+` > `+s.instant("?")+`
		RETURNING `+emergencyCols, tv(now), tv(cutoff))
	if err != nil {
		return nil, nil, fmt.Errorf("undo emergency confirmations: %w", err)
	}
	cancelled, err = collect(ctx, s, scanEmergency, `UPDATE emergency_access SET status=2, recovery_initiated_at=NULL,
		last_notification_at=NULL, grantor_stamp=`+emergencyStampSQL+`, updated_at=?
		WHERE status IN (3,4) AND grantor_stamp IS NOT NULL AND grantor_stamp <> `+emergencyStampSQL+`
		RETURNING `+emergencyCols, tv(now))
	if err != nil {
		return nil, nil, fmt.Errorf("cancel emergency recoveries: %w", err)
	}
	return cancelled, unconfirmed, nil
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
// they are not an owner, in any membership state. Each membership goes through
// DeleteMembership so its direct collection assignments go too (group
// assignments cascade); all in one transaction.
func (s *Store) DeleteNonOwnerMemberships(ctx context.Context, userID string) error {
	return s.Tx(ctx, func(tx *Store) error {
		list, err := tx.ListUserMemberships(ctx, userID)
		if err != nil {
			return err
		}
		for _, m := range list {
			if m.Type == model.MembershipOwner {
				continue
			}
			if err := tx.DeleteMembership(ctx, m.ID, m.OrgID); err != nil {
				return fmt.Errorf("delete non-owner membership: %w", err)
			}
		}
		return nil
	})
}
