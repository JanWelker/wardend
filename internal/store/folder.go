package store

import (
	"context"
	"fmt"

	"github.com/JanWelker/wardend/internal/model"
)

// This file is owned by the vault module.

const folderCols = `uuid, created_at, updated_at, user_uuid, name`

func scanFolder(r rowScanner) (*model.Folder, error) {
	f := &model.Folder{}
	if err := r.Scan(&f.ID, ts(&f.CreatedAt), ts(&f.UpdatedAt), &f.UserID, &f.Name); err != nil {
		return nil, notFound(err)
	}
	return f, nil
}

// CreateFolder inserts f.
func (s *Store) CreateFolder(ctx context.Context, f *model.Folder) error {
	if _, err := s.exec(ctx, `INSERT INTO folders (`+folderCols+`) VALUES (?,?,?,?,?)`,
		f.ID, tv(f.CreatedAt), tv(f.UpdatedAt), f.UserID, f.Name); err != nil {
		return fmt.Errorf("create folder: %w", err)
	}
	return nil
}

// UpdateFolder writes name and updated_at of the user's folder.
func (s *Store) UpdateFolder(ctx context.Context, f *model.Folder) error {
	n, err := s.exec(ctx, `UPDATE folders SET name=?, updated_at=? WHERE uuid=? AND user_uuid=?`,
		f.Name, tv(f.UpdatedAt), f.ID, f.UserID)
	if err != nil {
		return fmt.Errorf("update folder: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetFolder returns the folder id of user userID.
func (s *Store) GetFolder(ctx context.Context, id, userID string) (*model.Folder, error) {
	return scanFolder(s.q.QueryRowContext(ctx, `SELECT `+folderCols+` FROM folders WHERE uuid=? AND user_uuid=?`, id, userID))
}

// ListFolders returns the folders of a user.
func (s *Store) ListFolders(ctx context.Context, userID string) ([]*model.Folder, error) {
	return collect(ctx, s, scanFolder, `SELECT `+folderCols+` FROM folders WHERE user_uuid=? ORDER BY created_at, uuid`, userID)
}

// DeleteFolder deletes the user's folder; its cipher links cascade, the
// ciphers stay.
func (s *Store) DeleteFolder(ctx context.Context, id, userID string) error {
	n, err := s.exec(ctx, `DELETE FROM folders WHERE uuid=? AND user_uuid=?`, id, userID)
	if err != nil {
		return fmt.Errorf("delete folder: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteAllFolders deletes every folder of the user and returns the count.
func (s *Store) DeleteAllFolders(ctx context.Context, userID string) (int64, error) {
	n, err := s.exec(ctx, `DELETE FROM folders WHERE user_uuid=?`, userID)
	if err != nil {
		return 0, fmt.Errorf("delete folders: %w", err)
	}
	return n, nil
}
