package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/model"
)

// This file is owned by the vault module: ciphers, folders_ciphers,
// favorites, archives and ciphers_collections rows of the vault endpoints.

const cipherCols = `uuid, created_at, updated_at, user_uuid, organization_uuid, key, atype, name, notes, fields, data,
	password_history, deleted_at, reprompt`

func scanCipher(r rowScanner) (*model.Cipher, error) {
	c := &model.Cipher{}
	err := r.Scan(&c.ID, ts(&c.CreatedAt), ts(&c.UpdatedAt), &c.UserID, &c.OrgID, &c.Key, &c.Type, &c.Name, &c.Notes,
		&c.Fields, &c.Data, &c.PasswordHistory, nts(&c.DeletedAt), &c.Reprompt)
	if err != nil {
		return nil, notFound(err)
	}
	return c, nil
}

func cipherArgs(c *model.Cipher) []any {
	return []any{c.ID, tv(c.CreatedAt), tv(c.UpdatedAt), c.UserID, c.OrgID, c.Key, c.Type, c.Name, c.Notes, c.Fields,
		c.Data, c.PasswordHistory, ntv(c.DeletedAt), c.Reprompt}
}

// CreateCipher inserts c.
func (s *Store) CreateCipher(ctx context.Context, c *model.Cipher) error {
	if _, err := s.exec(ctx, `INSERT INTO ciphers (`+cipherCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		cipherArgs(c)...); err != nil {
		return fmt.Errorf("create cipher: %w", err)
	}
	return nil
}

// UpdateCipher writes every column of c.
func (s *Store) UpdateCipher(ctx context.Context, c *model.Cipher) error {
	a := cipherArgs(c)
	n, err := s.exec(ctx, `UPDATE ciphers SET created_at=?, updated_at=?, user_uuid=?, organization_uuid=?, key=?,
		atype=?, name=?, notes=?, fields=?, data=?, password_history=?, deleted_at=?, reprompt=? WHERE uuid=?`,
		append(a[1:], a[0])...)
	if err != nil {
		return fmt.Errorf("update cipher: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetCipher returns the cipher with id. Callers check access themselves.
func (s *Store) GetCipher(ctx context.Context, id string) (*model.Cipher, error) {
	return scanCipher(s.q.QueryRowContext(ctx, `SELECT `+cipherCols+` FROM ciphers WHERE uuid=?`, id))
}

// DeleteCipher deletes the cipher; foreign keys remove its folder,
// collection, favorite, archive and attachment rows (not the files).
func (s *Store) DeleteCipher(ctx context.Context, id string) error {
	n, err := s.exec(ctx, `DELETE FROM ciphers WHERE uuid=?`, id)
	if err != nil {
		return fmt.Errorf("delete cipher: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListOwnedCiphers returns the personal ciphers of a user.
func (s *Store) ListOwnedCiphers(ctx context.Context, userID string) ([]*model.Cipher, error) {
	return collect(ctx, s, scanCipher, `SELECT `+cipherCols+` FROM ciphers WHERE user_uuid=? ORDER BY created_at, uuid`, userID)
}

// ListOrgCiphers returns every cipher of an organization.
func (s *Store) ListOrgCiphers(ctx context.Context, orgID string) ([]*model.Cipher, error) {
	return collect(ctx, s, scanCipher, `SELECT `+cipherCols+` FROM ciphers WHERE organization_uuid=?
		ORDER BY created_at, uuid`, orgID)
}

// ListCiphersForUserAndOrgs returns the user's personal ciphers and every
// cipher of the given organizations. The caller filters by access.
func (s *Store) ListCiphersForUserAndOrgs(ctx context.Context, userID string, orgIDs []string) ([]*model.Cipher, error) {
	q := `SELECT ` + cipherCols + ` FROM ciphers WHERE user_uuid=?`
	args := []any{userID}
	if len(orgIDs) > 0 {
		q += ` OR organization_uuid IN (` + vaultPlaceholders(len(orgIDs)) + `)`
		for _, o := range orgIDs {
			args = append(args, o)
		}
	}
	return collect(ctx, s, scanCipher, q+` ORDER BY created_at, uuid`, args...)
}

// ListDeletedCiphersBefore returns trashed ciphers deleted before t.
func (s *Store) ListDeletedCiphersBefore(ctx context.Context, t time.Time) ([]*model.Cipher, error) {
	return collect(ctx, s, scanCipher, `SELECT `+cipherCols+` FROM ciphers WHERE deleted_at IS NOT NULL AND deleted_at < ?`, tv(t))
}

// placeholders returns "?,?,...,?" with n entries; the values are always
// passed as query arguments.
func vaultPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.Repeat("?,", n-1) + "?"
}

// ---- folders_ciphers (per user) ----

// GetCipherFolder returns the id of the user's folder holding the cipher, "" for none.
func (s *Store) GetCipherFolder(ctx context.Context, cipherID, userID string) (string, error) {
	var id string
	err := s.q.QueryRowContext(ctx, `SELECT fc.folder_uuid FROM folders_ciphers fc JOIN folders f ON f.uuid=fc.folder_uuid
		WHERE fc.cipher_uuid=? AND f.user_uuid=? LIMIT 1`, cipherID, userID).Scan(&id)
	if err := notFound(err); err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", nil
		}
		return "", err
	}
	return id, nil
}

// SetCipherFolder puts the cipher into folderID of the user ("" removes it
// from the user's folders). The caller checked that folderID belongs to userID.
func (s *Store) SetCipherFolder(ctx context.Context, cipherID, userID, folderID string) error {
	if _, err := s.exec(ctx, `DELETE FROM folders_ciphers WHERE cipher_uuid=? AND folder_uuid IN
		(SELECT uuid FROM folders WHERE user_uuid=?)`, cipherID, userID); err != nil {
		return fmt.Errorf("clear cipher folder: %w", err)
	}
	if folderID == "" {
		return nil
	}
	if _, err := s.exec(ctx, `INSERT INTO folders_ciphers (cipher_uuid, folder_uuid)
		SELECT ?, uuid FROM folders WHERE uuid=? AND user_uuid=?`, cipherID, folderID, userID); err != nil {
		return fmt.Errorf("set cipher folder: %w", err)
	}
	return nil
}

// CipherFoldersOfUser maps cipher id to the user's folder id.
func (s *Store) CipherFoldersOfUser(ctx context.Context, userID string) (map[string]string, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT fc.cipher_uuid, fc.folder_uuid FROM folders_ciphers fc
		JOIN folders f ON f.uuid=fc.folder_uuid WHERE f.user_uuid=?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var c, f string
		if err := rows.Scan(&c, &f); err != nil {
			return nil, err
		}
		out[c] = f
	}
	return out, rows.Err()
}

// ---- favorites ----

// IsFavorite reports whether the user marked the cipher as favorite.
func (s *Store) IsFavorite(ctx context.Context, cipherID, userID string) (bool, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM favorites WHERE cipher_uuid=? AND user_uuid=?`, cipherID, userID).Scan(&n)
	return n > 0, err
}

// SetFavorite marks or unmarks the cipher as the user's favorite.
func (s *Store) SetFavorite(ctx context.Context, cipherID, userID string, fav bool) error {
	var err error
	if fav {
		_, err = s.exec(ctx, `INSERT INTO favorites (user_uuid, cipher_uuid) VALUES (?,?) ON CONFLICT DO NOTHING`, userID, cipherID)
	} else {
		_, err = s.exec(ctx, `DELETE FROM favorites WHERE user_uuid=? AND cipher_uuid=?`, userID, cipherID)
	}
	if err != nil {
		return fmt.Errorf("set favorite: %w", err)
	}
	return nil
}

// FavoritesOfUser returns the set of cipher ids the user marked as favorite.
func (s *Store) FavoritesOfUser(ctx context.Context, userID string) (map[string]bool, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT cipher_uuid FROM favorites WHERE user_uuid=?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out[c] = true
	}
	return out, rows.Err()
}

// ---- archives ----

// GetArchivedAt returns when the user archived the cipher, nil when not archived.
func (s *Store) GetArchivedAt(ctx context.Context, cipherID, userID string) (*time.Time, error) {
	var t *time.Time
	err := s.q.QueryRowContext(ctx, `SELECT archived_at FROM archives WHERE cipher_uuid=? AND user_uuid=?`,
		cipherID, userID).Scan(nts(&t))
	if err := notFound(err); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return t, nil
}

// SetArchived archives the cipher for the user at t, or unarchives it when t is nil.
func (s *Store) SetArchived(ctx context.Context, cipherID, userID string, t *time.Time) error {
	var err error
	if t != nil {
		_, err = s.exec(ctx, `INSERT INTO archives (user_uuid, cipher_uuid, archived_at) VALUES (?,?,?)
			ON CONFLICT (user_uuid, cipher_uuid) DO UPDATE SET archived_at=excluded.archived_at`, userID, cipherID, tv(*t))
	} else {
		_, err = s.exec(ctx, `DELETE FROM archives WHERE user_uuid=? AND cipher_uuid=?`, userID, cipherID)
	}
	if err != nil {
		return fmt.Errorf("set archived: %w", err)
	}
	return nil
}

// ArchivesOfUser maps cipher id to the archive time for the user.
func (s *Store) ArchivesOfUser(ctx context.Context, userID string) (map[string]time.Time, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT cipher_uuid, archived_at FROM archives WHERE user_uuid=?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var c string
		var t time.Time
		if err := rows.Scan(&c, ts(&t)); err != nil {
			return nil, err
		}
		out[c] = t
	}
	return out, rows.Err()
}

// ---- ciphers_collections ----

// VaultCipherCollection is a collection a cipher is in, with the My Items owner
// of the collection (DefaultUserID, nil for shared collections).
type VaultCipherCollection struct {
	CipherID      string
	CollectionID  string
	DefaultUserID *string
}

func scanCipherCollections(ctx context.Context, s *Store, q string, args ...any) ([]VaultCipherCollection, error) {
	rows, err := s.q.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VaultCipherCollection
	for rows.Next() {
		var c VaultCipherCollection
		if err := rows.Scan(&c.CipherID, &c.CollectionID, &c.DefaultUserID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CollectionsOfCipher returns the collections the cipher is in. Only
// collections of the cipher's own organization count.
func (s *Store) CollectionsOfCipher(ctx context.Context, cipherID string) ([]VaultCipherCollection, error) {
	return scanCipherCollections(ctx, s, `SELECT cc.cipher_uuid, cc.collection_uuid, c.default_user_uuid
		FROM ciphers_collections cc JOIN collections c ON c.uuid=cc.collection_uuid
		JOIN ciphers ci ON ci.uuid=cc.cipher_uuid AND ci.organization_uuid=c.org_uuid
		WHERE cc.cipher_uuid=? ORDER BY cc.collection_uuid`, cipherID)
}

// CipherCollectionsOfOrgs returns the collection links of every cipher of the organizations.
func (s *Store) CipherCollectionsOfOrgs(ctx context.Context, orgIDs []string) ([]VaultCipherCollection, error) {
	if len(orgIDs) == 0 {
		return nil, nil
	}
	args := make([]any, len(orgIDs))
	for i, o := range orgIDs {
		args[i] = o
	}
	return scanCipherCollections(ctx, s, `SELECT cc.cipher_uuid, cc.collection_uuid, c.default_user_uuid
		FROM ciphers_collections cc JOIN collections c ON c.uuid=cc.collection_uuid
		JOIN ciphers ci ON ci.uuid=cc.cipher_uuid AND ci.organization_uuid=c.org_uuid
		WHERE c.org_uuid IN (`+vaultPlaceholders(len(orgIDs))+`) ORDER BY cc.cipher_uuid, cc.collection_uuid`, args...)
}

// AddCipherToCollection links the cipher to the collection (idempotent).
func (s *Store) AddCipherToCollection(ctx context.Context, cipherID, collectionID string) error {
	if _, err := s.exec(ctx, `INSERT INTO ciphers_collections (cipher_uuid, collection_uuid) VALUES (?,?)
		ON CONFLICT DO NOTHING`, cipherID, collectionID); err != nil {
		return fmt.Errorf("add cipher to collection: %w", err)
	}
	return nil
}

// RemoveCipherFromCollection unlinks the cipher from the collection.
func (s *Store) RemoveCipherFromCollection(ctx context.Context, cipherID, collectionID string) error {
	if _, err := s.exec(ctx, `DELETE FROM ciphers_collections WHERE cipher_uuid=? AND collection_uuid=?`,
		cipherID, collectionID); err != nil {
		return fmt.Errorf("remove cipher from collection: %w", err)
	}
	return nil
}

// RemoveCipherFromSharedCollections unlinks the cipher from every collection
// that is not a My Items collection.
func (s *Store) RemoveCipherFromSharedCollections(ctx context.Context, cipherID string) error {
	if _, err := s.exec(ctx, `DELETE FROM ciphers_collections WHERE cipher_uuid=? AND collection_uuid IN
		(SELECT uuid FROM collections WHERE default_user_uuid IS NULL)`, cipherID); err != nil {
		return fmt.Errorf("remove cipher from shared collections: %w", err)
	}
	return nil
}
