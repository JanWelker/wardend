package store

import (
	"context"
	"fmt"
	"time"

	"github.com/JanWelker/wardend/internal/model"
)

// This file is owned by the notify module (login with device).

const authRequestCols = `uuid, user_uuid, organization_uuid, request_device_identifier, device_type, request_ip,
	response_device_id, access_code, public_key, enc_key, master_password_hash, approved, creation_date,
	response_date, authentication_date, user_stamp`

func scanAuthRequest(r rowScanner) (*model.AuthRequest, error) {
	a := &model.AuthRequest{}
	var approved *int64
	err := r.Scan(&a.ID, &a.UserID, &a.OrgID, &a.RequestDeviceIdentifier, &a.DeviceType, &a.RequestIP,
		&a.ResponseDeviceID, &a.AccessCodeHash, &a.PublicKey, &a.EncKey, &a.MasterPasswordHash, &approved,
		ts(&a.CreationDate), nts(&a.ResponseDate), nts(&a.AuthenticationDate), &a.UserStamp)
	if err != nil {
		return nil, notFound(err)
	}
	if approved != nil {
		b := *approved != 0
		a.Approved = &b
	}
	return a, nil
}

// CreateAuthRequest inserts a. AccessCodeHash must already be hashed.
func (s *Store) CreateAuthRequest(ctx context.Context, a *model.AuthRequest) error {
	_, err := s.exec(ctx, `INSERT INTO auth_requests (`+authRequestCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.UserID, a.OrgID, a.RequestDeviceIdentifier, a.DeviceType, a.RequestIP, a.ResponseDeviceID,
		a.AccessCodeHash, a.PublicKey, a.EncKey, a.MasterPasswordHash, a.Approved, tv(a.CreationDate),
		ntv(a.ResponseDate), ntv(a.AuthenticationDate), a.UserStamp)
	if err != nil {
		return fmt.Errorf("create auth request: %w", err)
	}
	return nil
}

// GetAuthRequest returns the request with the given id (no user scoping: the
// unauthenticated response endpoint proves access with the access code).
func (s *Store) GetAuthRequest(ctx context.Context, id string) (*model.AuthRequest, error) {
	return scanAuthRequest(s.q.QueryRowContext(ctx, `SELECT `+authRequestCols+` FROM auth_requests WHERE uuid=?`, id))
}

// GetAuthRequestForUser returns the request id if it belongs to userID.
func (s *Store) GetAuthRequestForUser(ctx context.Context, id, userID string) (*model.AuthRequest, error) {
	return scanAuthRequest(s.q.QueryRowContext(ctx, `SELECT `+authRequestCols+`
		FROM auth_requests WHERE uuid=? AND user_uuid=?`, id, userID))
}

// ListPendingAuthRequests returns the user's unanswered requests created at
// or after notBefore, newest first.
func (s *Store) ListPendingAuthRequests(ctx context.Context, userID string, notBefore time.Time) ([]*model.AuthRequest, error) {
	return collect(ctx, s, scanAuthRequest, `SELECT `+authRequestCols+` FROM auth_requests
		WHERE user_uuid=? AND approved IS NULL AND creation_date>=? ORDER BY creation_date DESC`, userID, tv(notBefore))
}

// CountPendingAuthRequests counts the user's unanswered requests created at or after notBefore.
func (s *Store) CountPendingAuthRequests(ctx context.Context, userID string, notBefore time.Time) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_requests
		WHERE user_uuid=? AND approved IS NULL AND creation_date>=?`, userID, tv(notBefore)).Scan(&n)
	return n, err
}

// ApproveAuthRequest records an approval. It only succeeds once, for an
// unanswered request of userID created at or after notBefore, while the user's
// security stamp still is stamp (the approver authenticated with it; a
// rotation in between, such as a password change, refuses the approval);
// false otherwise. The stamp is stored with the approval. A request that a
// newer pending request of the same device has superseded cannot be approved
// (upstream: only the most recent pending request per device).
func (s *Store) ApproveAuthRequest(ctx context.Context, id, userID, encKey string, masterPasswordHash *string, deviceID, stamp string, now, notBefore time.Time) (bool, error) {
	n, err := s.exec(ctx, `UPDATE auth_requests SET approved=1, enc_key=?, master_password_hash=?,
		response_device_id=?, response_date=?, user_stamp=? WHERE uuid=? AND user_uuid=? AND approved IS NULL AND creation_date>=?
		AND (SELECT security_stamp FROM users WHERE uuid=?)=?
		AND NOT EXISTS (SELECT 1 FROM auth_requests n WHERE n.user_uuid=auth_requests.user_uuid
			AND n.request_device_identifier=auth_requests.request_device_identifier
			AND n.approved IS NULL AND n.creation_date>=? AND (n.creation_date>auth_requests.creation_date
				OR (n.creation_date=auth_requests.creation_date AND n.rowid>auth_requests.rowid)))`,
		encKey, masterPasswordHash, deviceID, tv(now), stamp, id, userID, tv(notBefore), userID, stamp, tv(notBefore))
	return n == 1, err
}

// DenyAuthRequest deletes an unanswered request of userID (a denied request
// has no reason to stay); false when there was none.
func (s *Store) DenyAuthRequest(ctx context.Context, id, userID string, notBefore time.Time) (bool, error) {
	n, err := s.exec(ctx, `DELETE FROM auth_requests WHERE uuid=? AND user_uuid=? AND approved IS NULL AND creation_date>=?`,
		id, userID, tv(notBefore))
	return n == 1, err
}

// MarkAuthRequestUsed sets the authentication date once; false when it was already set.
func (s *Store) MarkAuthRequestUsed(ctx context.Context, id string, now time.Time) (bool, error) {
	n, err := s.exec(ctx, `UPDATE auth_requests SET authentication_date=? WHERE uuid=? AND authentication_date IS NULL`,
		tv(now), id)
	return n == 1, err
}

// PurgeAuthRequests deletes requests created before cutoff and returns how many.
func (s *Store) PurgeAuthRequests(ctx context.Context, cutoff time.Time) (int64, error) {
	return s.exec(ctx, `DELETE FROM auth_requests WHERE creation_date<?`, tv(cutoff))
}

// DeleteAuthRequestsForUser deletes every login-with-device request of the
// user, pending or approved. Called when the security stamp rotates.
func (s *Store) DeleteAuthRequestsForUser(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, `DELETE FROM auth_requests WHERE user_uuid=?`, userID)
	return err
}
