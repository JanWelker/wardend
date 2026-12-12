package store

import (
	"context"
	"fmt"
	"time"

	"github.com/JanWelker/wardend/internal/model"
)

const sendCols = `uuid, user_uuid, name, notes, atype, auth_type, data, akey, password_hash, password_salt,
	password_iter, max_access_count, access_count, emails, creation_date, revision_date, expiration_date,
	deletion_date, disabled, hide_email, file_size, file_pending`

func scanSend(r rowScanner) (*model.Send, error) {
	s := &model.Send{}
	err := r.Scan(&s.ID, &s.UserID, &s.Name, &s.Notes, &s.Type, &s.AuthType, &s.Data, &s.AKey, &s.PasswordHash,
		&s.PasswordSalt, &s.PasswordIter, &s.MaxAccessCount, &s.AccessCount, &s.Emails, ts(&s.CreationDate),
		ts(&s.RevisionDate), nts(&s.ExpirationDate), ts(&s.DeletionDate), &s.Disabled, &s.HideEmail, &s.FileSize, &s.FilePending)
	if err != nil {
		return nil, notFound(err)
	}
	return s, nil
}

func sendArgs(s *model.Send) []any {
	return []any{s.ID, s.UserID, s.Name, s.Notes, s.Type, s.AuthType, s.Data, s.AKey, s.PasswordHash, s.PasswordSalt,
		s.PasswordIter, s.MaxAccessCount, s.AccessCount, s.Emails, tv(s.CreationDate), tv(s.RevisionDate),
		ntv(s.ExpirationDate), tv(s.DeletionDate), s.Disabled, s.HideEmail, s.FileSize, s.FilePending}
}

// CreateSend inserts s.
func (s *Store) CreateSend(ctx context.Context, send *model.Send) error {
	_, err := s.exec(ctx, `INSERT INTO sends (`+sendCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		sendArgs(send)...)
	if err != nil {
		return fmt.Errorf("create send: %w", err)
	}
	return nil
}

// UpdateSend writes the owner-editable columns of send (not the access
// count, which only RegisterSendAccess changes, so an edit never rolls back
// concurrent accesses). The data of a file send (file id, size, validated)
// is not owner-editable and only CompleteSendFile writes it, so an edit based on
// a stale read cannot undo a completed upload. The row must belong to
// send.UserID.
func (s *Store) UpdateSend(ctx context.Context, send *model.Send) error {
	n, err := s.exec(ctx, `UPDATE sends SET name=?, notes=?, auth_type=?,
		data=CASE WHEN atype=1 THEN data ELSE ? END, akey=?, password_hash=?,
		password_salt=?, password_iter=?, max_access_count=?, emails=?, revision_date=?, expiration_date=?,
		deletion_date=?, disabled=?, hide_email=? WHERE uuid=? AND user_uuid=?`,
		send.Name, send.Notes, send.AuthType, send.Data, send.AKey, send.PasswordHash, send.PasswordSalt,
		send.PasswordIter, send.MaxAccessCount, send.Emails, tv(send.RevisionDate), ntv(send.ExpirationDate),
		tv(send.DeletionDate), send.Disabled, send.HideEmail, send.ID, send.UserID)
	if err != nil {
		return fmt.Errorf("update send: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// RemoveSendPassword drops the password and the e-mail list of a Send and
// makes it open to anyone with the link. It writes only those columns and
// the revision date, and only while the row still has the revision date the
// decision was based on (readRev), so an edit that landed in between (a
// disabled flag, a shorter expiry) is never written back over. ErrConflict
// when the row changed, ErrNotFound when it is not userID's.
func (s *Store) RemoveSendPassword(ctx context.Context, id, userID string, readRev, now time.Time, authNone int) error {
	n, err := s.exec(ctx, `UPDATE sends SET auth_type=?, password_hash=NULL, password_salt=NULL, password_iter=NULL,
		emails=NULL, revision_date=? WHERE uuid=? AND user_uuid=? AND revision_date=?`,
		authNone, tv(now), id, userID, tv(readRev))
	if err != nil {
		return fmt.Errorf("remove send password: %w", err)
	}
	if n > 0 {
		return nil
	}
	if _, err := s.GetSendForUser(ctx, id, userID); err != nil {
		return err
	}
	return ErrConflict
}

// GetSend returns the send with id, whoever owns it. Only for anonymous
// access paths; owner endpoints use GetSendForUser.
func (s *Store) GetSend(ctx context.Context, id string) (*model.Send, error) {
	return scanSend(s.q.QueryRowContext(ctx, `SELECT `+sendCols+` FROM sends WHERE uuid=?`, id))
}

// GetSendForUser returns the send with id if it belongs to userID.
func (s *Store) GetSendForUser(ctx context.Context, id, userID string) (*model.Send, error) {
	return scanSend(s.q.QueryRowContext(ctx, `SELECT `+sendCols+` FROM sends WHERE uuid=? AND user_uuid=?`, id, userID))
}

// ListSends returns the sends of a user, oldest first.
func (s *Store) ListSends(ctx context.Context, userID string) ([]*model.Send, error) {
	return collect(ctx, s, scanSend, `SELECT `+sendCols+` FROM sends WHERE user_uuid=? ORDER BY creation_date, uuid`, userID)
}

// DeleteSend removes the send (and its OTP rows by cascade). Returns
// ErrNotFound if it does not exist.
func (s *Store) DeleteSend(ctx context.Context, id string) error {
	n, err := s.exec(ctx, `DELETE FROM sends WHERE uuid=?`, id)
	if err != nil {
		return fmt.Errorf("delete send: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// RegisterSendAccess counts one access in a single statement that also
// re-checks everything that makes a send accessible (not disabled, not
// expired, not past its deletion date, below max_access_count). Because the
// check and the increment cannot be separated, concurrent requests can never
// push access_count past max_access_count. Returns false if the access was
// refused.
//
// The send's revision_date is deliberately left alone (vaultwarden moves it
// on every access): it marks owner edits, and send_access tokens are bound
// to it, so a recipient's access must not invalidate other recipients'
// tokens. The owner's clients still learn of the new count through the
// account revision date.
func (s *Store) RegisterSendAccess(ctx context.Context, id string, now time.Time) (bool, error) {
	n, err := s.exec(ctx, `UPDATE sends SET access_count=access_count+1
		WHERE uuid=? AND disabled=0
		AND (max_access_count IS NULL OR access_count < max_access_count)
		AND (expiration_date IS NULL OR expiration_date > ?)
		AND deletion_date > ?`, id, tv(now), tv(now))
	if err != nil {
		return false, fmt.Errorf("register send access: %w", err)
	}
	return n == 1, nil
}

// SendFileBytes returns the total size of the file sends of a user: the
// announced size until the upload finished, then the stored size. It reads
// the server-written file_size column, never the data column (which also
// holds client-chosen fields that a JSON parser may refuse).
func (s *Store) SendFileBytes(ctx context.Context, userID string) (int64, error) {
	var total int64
	err := s.q.QueryRowContext(ctx, `SELECT COALESCE(SUM(file_size),0) FROM sends WHERE user_uuid=? AND atype=1`,
		userID).Scan(&total)
	if err != nil {
		return 0, fmt.Errorf("send file bytes: %w", err)
	}
	return total, nil
}

// ListSendsToPurge returns sends past their deletion date plus file sends
// whose upload never completed (file_pending) and that were created before
// staleBefore.
func (s *Store) ListSendsToPurge(ctx context.Context, now, staleBefore time.Time) ([]*model.Send, error) {
	return collect(ctx, s, scanSend, `SELECT `+sendCols+` FROM sends WHERE deletion_date < ?
		OR (atype=1 AND creation_date < ? AND file_pending=1)`,
		tv(now), tv(staleBefore))
}

// ---- Email OTP ----

// UpsertSendOTP stores (replaces) the hashed code for send and email.
func (s *Store) UpsertSendOTP(ctx context.Context, o *model.SendOTP) error {
	_, err := s.exec(ctx, `INSERT INTO sends_otp (send_uuid, email, code, creation_date, revision_date, expiration_date)
		VALUES (?,?,?,?,?,?) ON CONFLICT (send_uuid, email) DO UPDATE SET code=excluded.code, attempts=0,
		revision_date=excluded.revision_date, expiration_date=excluded.expiration_date`,
		o.SendID, o.Email, o.CodeHash, tv(o.CreationDate), tv(o.RevisionDate), tv(o.ExpirationDate))
	if err != nil {
		return fmt.Errorf("upsert send otp: %w", err)
	}
	return nil
}

// GetSendOTP returns the pending code of send and email.
func (s *Store) GetSendOTP(ctx context.Context, sendID, email string) (*model.SendOTP, error) {
	o := &model.SendOTP{}
	err := s.q.QueryRowContext(ctx, `SELECT send_uuid, email, code, creation_date, revision_date, expiration_date
		FROM sends_otp WHERE send_uuid=? AND email=?`, sendID, email).
		Scan(&o.SendID, &o.Email, &o.CodeHash, ts(&o.CreationDate), ts(&o.RevisionDate), ts(&o.ExpirationDate))
	if err != nil {
		return nil, notFound(err)
	}
	return o, nil
}

// ConsumeSendOTP deletes the code of send and email and reports whether a
// row existed, so a code is single use even under concurrent requests.
func (s *Store) ConsumeSendOTP(ctx context.Context, sendID, email string) (bool, error) {
	n, err := s.exec(ctx, `DELETE FROM sends_otp WHERE send_uuid=? AND email=?`, sendID, email)
	return n == 1, err
}

// ChargeSendOTPAttempt counts one guess against the code of send and email,
// before the code is compared, and reports whether the guess may be compared:
// false when no code exists or its limit guesses are used up (a parallel guess
// that loses the race for the last attempt never gets to compare). The
// counter moves in one guarded UPDATE, so parallel requests cannot exceed limit.
func (s *Store) ChargeSendOTPAttempt(ctx context.Context, sendID, email string, limit int) (bool, error) {
	n, err := s.exec(ctx, `UPDATE sends_otp SET attempts=attempts+1 WHERE send_uuid=? AND email=? AND attempts<?`, sendID, email, limit)
	if err != nil {
		return false, fmt.Errorf("charge send otp attempt: %w", err)
	}
	return n == 1, nil
}

// VoidSendOTPIfSpent deletes the code of send and email once its guesses are
// used up, so a new code has to be requested.
func (s *Store) VoidSendOTPIfSpent(ctx context.Context, sendID, email string, limit int) error {
	_, err := s.exec(ctx, `DELETE FROM sends_otp WHERE send_uuid=? AND email=? AND attempts>=?`, sendID, email, limit)
	return err
}

// DeleteExpiredSendOTPs removes codes past their expiry.
func (s *Store) DeleteExpiredSendOTPs(ctx context.Context, now time.Time) error {
	_, err := s.exec(ctx, `DELETE FROM sends_otp WHERE expiration_date < ?`, tv(now))
	return err
}

// CompleteSendFile records the upload of a file send owned by userID: it
// replaces only the file columns (data, file_size, file_pending), so a
// concurrent edit of other columns is not overwritten, and only while the
// upload is still pending. ErrConflict means the send was completed (or
// removed) in the meantime; its stored file then belongs to that upload.
func (s *Store) CompleteSendFile(ctx context.Context, id, userID, data string, size int64, now time.Time) error {
	n, err := s.exec(ctx, `UPDATE sends SET data=?, file_size=?, file_pending=0, revision_date=?
		WHERE uuid=? AND user_uuid=? AND atype=1 AND file_pending=1`, data, size, tv(now), id, userID)
	if err != nil {
		return fmt.Errorf("complete send file: %w", err)
	}
	if n == 0 {
		return ErrConflict
	}
	return nil
}
