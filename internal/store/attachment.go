package store

import (
	"context"
	"fmt"

	"github.com/JanWelker/wardend/internal/model"
)

// This file is owned by the vault module. Attachment files live in storage
// area "attachments" as <cipher_uuid>/<id>; deleting rows here never
// removes files, the caller does that.

const attachmentCols = `id, cipher_uuid, file_name, file_size, akey`

func scanAttachment(r rowScanner) (*model.Attachment, error) {
	a := &model.Attachment{}
	if err := r.Scan(&a.ID, &a.CipherID, &a.FileName, &a.FileSize, &a.AKey); err != nil {
		return nil, notFound(err)
	}
	return a, nil
}

// CreateAttachment inserts a.
func (s *Store) CreateAttachment(ctx context.Context, a *model.Attachment) error {
	if _, err := s.exec(ctx, `INSERT INTO attachments (`+attachmentCols+`) VALUES (?,?,?,?,?)`,
		a.ID, a.CipherID, a.FileName, a.FileSize, a.AKey); err != nil {
		return fmt.Errorf("create attachment: %w", err)
	}
	return nil
}

// UpdateAttachment writes file name, size and key of the attachment.
func (s *Store) UpdateAttachment(ctx context.Context, a *model.Attachment) error {
	n, err := s.exec(ctx, `UPDATE attachments SET file_name=?, file_size=?, akey=? WHERE id=? AND cipher_uuid=?`,
		a.FileName, a.FileSize, a.AKey, a.ID, a.CipherID)
	if err != nil {
		return fmt.Errorf("update attachment: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetAttachment returns attachment id of cipher cipherID.
func (s *Store) GetAttachment(ctx context.Context, id, cipherID string) (*model.Attachment, error) {
	return scanAttachment(s.q.QueryRowContext(ctx, `SELECT `+attachmentCols+` FROM attachments WHERE id=? AND cipher_uuid=?`,
		id, cipherID))
}

// DeleteAttachment deletes the attachment row.
func (s *Store) DeleteAttachment(ctx context.Context, id, cipherID string) error {
	n, err := s.exec(ctx, `DELETE FROM attachments WHERE id=? AND cipher_uuid=?`, id, cipherID)
	if err != nil {
		return fmt.Errorf("delete attachment: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListAttachments returns the attachments of a cipher.
func (s *Store) ListAttachments(ctx context.Context, cipherID string) ([]*model.Attachment, error) {
	return collect(ctx, s, scanAttachment, `SELECT `+attachmentCols+` FROM attachments WHERE cipher_uuid=? ORDER BY id`, cipherID)
}

// ListAttachmentsForUserAndOrgs returns the attachments of the user's
// personal ciphers and of every cipher of the organizations.
func (s *Store) ListAttachmentsForUserAndOrgs(ctx context.Context, userID string, orgIDs []string) ([]*model.Attachment, error) {
	q := `SELECT a.id, a.cipher_uuid, a.file_name, a.file_size, a.akey FROM attachments a
		JOIN ciphers c ON c.uuid=a.cipher_uuid WHERE c.user_uuid=?`
	args := []any{userID}
	if len(orgIDs) > 0 {
		q += ` OR c.organization_uuid IN (` + vaultPlaceholders(len(orgIDs)) + `)`
		for _, o := range orgIDs {
			args = append(args, o)
		}
	}
	return collect(ctx, s, scanAttachment, q+` ORDER BY a.id`, args...)
}

// AttachmentSizeByUser returns the total size of the attachments of the
// user's personal ciphers.
func (s *Store) AttachmentSizeByUser(ctx context.Context, userID string) (int64, error) {
	var n int64
	err := s.q.QueryRowContext(ctx, `SELECT COALESCE(SUM(a.file_size),0) FROM attachments a
		JOIN ciphers c ON c.uuid=a.cipher_uuid WHERE c.user_uuid=?`, userID).Scan(&n)
	return n, err
}

// AttachmentSizeByOrg returns the total size of the attachments of an organization's ciphers.
func (s *Store) AttachmentSizeByOrg(ctx context.Context, orgID string) (int64, error) {
	var n int64
	err := s.q.QueryRowContext(ctx, `SELECT COALESCE(SUM(a.file_size),0) FROM attachments a
		JOIN ciphers c ON c.uuid=a.cipher_uuid WHERE c.organization_uuid=?`, orgID).Scan(&n)
	return n, err
}

// CipherIDsWithAttachments returns the ids of the user's personal ciphers
// (userID set) or of an organization's ciphers (orgID set) that have
// attachments, so their files can be removed.
func (s *Store) CipherIDsWithAttachments(ctx context.Context, userID, orgID string) ([]string, error) {
	if orgID != "" {
		return vaultStrings(ctx, s, `SELECT DISTINCT c.uuid FROM ciphers c JOIN attachments a ON a.cipher_uuid=c.uuid
			WHERE c.organization_uuid=?`, orgID)
	}
	return vaultStrings(ctx, s, `SELECT DISTINCT c.uuid FROM ciphers c JOIN attachments a ON a.cipher_uuid=c.uuid
		WHERE c.user_uuid=?`, userID)
}
