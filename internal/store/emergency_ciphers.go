package store

import (
	"context"

	"github.com/JanWelker/wardend/internal/model"
)

// ListEmergencyCiphers returns the PERSONAL ciphers of a grantor (user_uuid
// set, never an organization cipher), including trashed ones like upstream.
// Read-only; the emergency view is the only caller.
func (s *Store) ListEmergencyCiphers(ctx context.Context, grantorID string) ([]*model.Cipher, error) {
	return collect(ctx, s, func(r rowScanner) (*model.Cipher, error) {
		c := &model.Cipher{}
		err := r.Scan(&c.ID, ts(&c.CreatedAt), ts(&c.UpdatedAt), &c.UserID, &c.OrgID, &c.Key, &c.Type, &c.Name,
			&c.Notes, &c.Fields, &c.Data, &c.PasswordHistory, nts(&c.DeletedAt), &c.Reprompt)
		return c, err
	}, `SELECT uuid, created_at, updated_at, user_uuid, organization_uuid, key, atype, name, notes, fields, data,
		password_history, deleted_at, reprompt FROM ciphers WHERE user_uuid=? AND organization_uuid IS NULL
		ORDER BY created_at, uuid`, grantorID)
}

// ListEmergencyAttachments returns the attachments of the grantor's personal ciphers.
func (s *Store) ListEmergencyAttachments(ctx context.Context, grantorID string) ([]*model.Attachment, error) {
	return collect(ctx, s, func(r rowScanner) (*model.Attachment, error) {
		a := &model.Attachment{}
		err := r.Scan(&a.ID, &a.CipherID, &a.FileName, &a.FileSize, &a.AKey)
		return a, err
	}, `SELECT a.id, a.cipher_uuid, a.file_name, a.file_size, a.akey FROM attachments a
		JOIN ciphers c ON c.uuid=a.cipher_uuid WHERE c.user_uuid=? AND c.organization_uuid IS NULL
		ORDER BY a.cipher_uuid, a.id`, grantorID)
}
