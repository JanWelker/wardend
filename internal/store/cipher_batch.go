package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/model"
)

// This file is owned by the vault module: multi-row writes of ciphers and
// their per-user rows for import and key rotation. Both write every item in
// one transaction that holds the writer lock, so the number of round trips
// it makes is the time other writes wait; these statements write up to
// batchRows items each instead of one.
//
// Portability: multi-row VALUES and UPDATE ... FROM (VALUES ...) run
// unchanged on SQLite (3.33 or newer) and PostgreSQL. The columns of a
// VALUES list are named column1, column2, ... in both. PostgreSQL types a
// parameter in such a list as text unless told otherwise, so integer
// columns are cast in every row. A statement carries at most
// batchRows*columns parameters, far below the limits of both databases
// (SQLite 32766, PostgreSQL 65535).

// batchRows is the most rows one statement writes.
const batchRows = 200

// eachBatch calls fn with consecutive slices [lo, hi) of n items, batchRows
// at a time, and stops at the first error.
func eachBatch(n int, fn func(lo, hi int) error) error {
	for lo := 0; lo < n; lo += batchRows {
		if err := fn(lo, min(lo+batchRows, n)); err != nil {
			return err
		}
	}
	return nil
}

// valueRows returns n rows of the tuple row, comma separated.
func valueRows(n int, row string) string {
	return strings.TrimSuffix(strings.Repeat(row+",", n), ",")
}

// cipherRow is one row of cipherArgs, with the integer columns (atype,
// reprompt) cast so PostgreSQL does not read them as text in a VALUES list.
const cipherRow = `(?,?,?,?,?,?,CAST(? AS BIGINT),?,?,?,?,?,?,CAST(? AS BIGINT))`

// CreateCiphers inserts cs.
func (s *Store) CreateCiphers(ctx context.Context, cs []*model.Cipher) error {
	return eachBatch(len(cs), func(lo, hi int) error {
		args := make([]any, 0, (hi-lo)*14)
		for _, c := range cs[lo:hi] {
			args = append(args, cipherArgs(c)...)
		}
		if _, err := s.exec(ctx, `INSERT INTO ciphers (`+cipherCols+`) VALUES `+valueRows(hi-lo, cipherRow), args...); err != nil {
			return fmt.Errorf("create ciphers: %w", err)
		}
		return nil
	})
}

// UpdateCiphers writes every column of each of cs, like UpdateCipher.
// ErrNotFound when one of them does not exist (cs must not repeat a cipher).
func (s *Store) UpdateCiphers(ctx context.Context, cs []*model.Cipher) error {
	return eachBatch(len(cs), func(lo, hi int) error {
		args := make([]any, 0, (hi-lo)*14)
		for _, c := range cs[lo:hi] {
			args = append(args, cipherArgs(c)...)
		}
		n, err := s.exec(ctx, `UPDATE ciphers SET created_at=v.column2, updated_at=v.column3, user_uuid=v.column4,
			organization_uuid=v.column5, key=v.column6, atype=v.column7, name=v.column8, notes=v.column9, fields=v.column10,
			data=v.column11, password_history=v.column12, deleted_at=v.column13, reprompt=v.column14
			FROM (VALUES `+valueRows(hi-lo, cipherRow)+`) AS v WHERE ciphers.uuid=v.column1`, args...)
		if err != nil {
			return fmt.Errorf("update ciphers: %w", err)
		}
		if n != int64(hi-lo) {
			return fmt.Errorf("update ciphers: %w", ErrNotFound)
		}
		return nil
	})
}

// CreateFolders inserts fs.
func (s *Store) CreateFolders(ctx context.Context, fs []*model.Folder) error {
	return eachBatch(len(fs), func(lo, hi int) error {
		args := make([]any, 0, (hi-lo)*5)
		for _, f := range fs[lo:hi] {
			args = append(args, f.ID, tv(f.CreatedAt), tv(f.UpdatedAt), f.UserID, f.Name)
		}
		if _, err := s.exec(ctx, `INSERT INTO folders (`+folderCols+`) VALUES `+valueRows(hi-lo, `(?,?,?,?,?)`), args...); err != nil {
			return fmt.Errorf("create folders: %w", err)
		}
		return nil
	})
}

// UpdateFolders writes name and updated_at of each of the user's folders
// fs, like UpdateFolder. ErrNotFound when one of them is not the user's.
func (s *Store) UpdateFolders(ctx context.Context, userID string, fs []*model.Folder) error {
	return eachBatch(len(fs), func(lo, hi int) error {
		args := make([]any, 0, (hi-lo)*3+1)
		for _, f := range fs[lo:hi] {
			args = append(args, f.ID, f.Name, tv(f.UpdatedAt))
		}
		args = append(args, userID)
		n, err := s.exec(ctx, `UPDATE folders SET name=v.column2, updated_at=v.column3
			FROM (VALUES `+valueRows(hi-lo, `(?,?,?)`)+`) AS v WHERE folders.uuid=v.column1 AND folders.user_uuid=?`, args...)
		if err != nil {
			return fmt.Errorf("update folders: %w", err)
		}
		if n != int64(hi-lo) {
			return fmt.Errorf("update folders: %w", ErrNotFound)
		}
		return nil
	})
}

// idArgs returns the arguments for "first, ids..." and the placeholders of ids.
func idArgs(first any, ids []string) (args []any, marks string) {
	args = make([]any, 0, len(ids)+1)
	args = append(args, first)
	for _, id := range ids {
		args = append(args, id)
	}
	return args, vaultPlaceholders(len(ids))
}

// ClearCipherFolders removes the ciphers from the user's folders (the
// first half of SetCipherFolder for many ciphers).
func (s *Store) ClearCipherFolders(ctx context.Context, userID string, cipherIDs []string) error {
	return eachBatch(len(cipherIDs), func(lo, hi int) error {
		args, marks := idArgs(userID, cipherIDs[lo:hi])
		if _, err := s.exec(ctx, `DELETE FROM folders_ciphers WHERE folder_uuid IN (SELECT uuid FROM folders WHERE user_uuid=?)
			AND cipher_uuid IN (`+marks+`)`, args...); err != nil {
			return fmt.Errorf("clear cipher folders: %w", err)
		}
		return nil
	})
}

// CipherFolder puts a cipher into a folder.
type CipherFolder struct{ CipherID, FolderID string }

// AddCipherFolders puts each cipher into its folder, for folders of the
// user only (the second half of SetCipherFolder for many ciphers). The
// ciphers must not be in a folder of the user (ClearCipherFolders).
func (s *Store) AddCipherFolders(ctx context.Context, userID string, links []CipherFolder) error {
	return eachBatch(len(links), func(lo, hi int) error {
		args := make([]any, 0, (hi-lo)*2+1)
		for _, l := range links[lo:hi] {
			args = append(args, l.CipherID, l.FolderID)
		}
		args = append(args, userID)
		if _, err := s.exec(ctx, `INSERT INTO folders_ciphers (cipher_uuid, folder_uuid)
			SELECT v.column1, v.column2 FROM (VALUES `+valueRows(hi-lo, `(?,?)`)+`) AS v
			WHERE EXISTS (SELECT 1 FROM folders f WHERE f.uuid=v.column2 AND f.user_uuid=?)`, args...); err != nil {
			return fmt.Errorf("set cipher folders: %w", err)
		}
		return nil
	})
}

// SetFavorites marks (fav) or unmarks the ciphers as favorites of the user.
func (s *Store) SetFavorites(ctx context.Context, userID string, cipherIDs []string, fav bool) error {
	return eachBatch(len(cipherIDs), func(lo, hi int) error {
		var err error
		if fav {
			args := make([]any, 0, (hi-lo)*2)
			for _, id := range cipherIDs[lo:hi] {
				args = append(args, userID, id)
			}
			_, err = s.exec(ctx, `INSERT INTO favorites (user_uuid, cipher_uuid) VALUES `+valueRows(hi-lo, `(?,?)`)+
				` ON CONFLICT DO NOTHING`, args...)
		} else {
			args, marks := idArgs(userID, cipherIDs[lo:hi])
			_, err = s.exec(ctx, `DELETE FROM favorites WHERE user_uuid=? AND cipher_uuid IN (`+marks+`)`, args...)
		}
		if err != nil {
			return fmt.Errorf("set favorites: %w", err)
		}
		return nil
	})
}

// CipherArchive is the archive time of a cipher.
type CipherArchive struct {
	CipherID string
	At       time.Time
}

// SetArchives archives the ciphers for the user at the given times (cipher
// ids must not repeat).
func (s *Store) SetArchives(ctx context.Context, userID string, as []CipherArchive) error {
	return eachBatch(len(as), func(lo, hi int) error {
		args := make([]any, 0, (hi-lo)*3)
		for _, a := range as[lo:hi] {
			args = append(args, userID, a.CipherID, tv(a.At))
		}
		if _, err := s.exec(ctx, `INSERT INTO archives (user_uuid, cipher_uuid, archived_at) VALUES `+valueRows(hi-lo, `(?,?,?)`)+
			` ON CONFLICT (user_uuid, cipher_uuid) DO UPDATE SET archived_at=excluded.archived_at`, args...); err != nil {
			return fmt.Errorf("set archives: %w", err)
		}
		return nil
	})
}

// ClearArchives unarchives the ciphers for the user.
func (s *Store) ClearArchives(ctx context.Context, userID string, cipherIDs []string) error {
	return eachBatch(len(cipherIDs), func(lo, hi int) error {
		args, marks := idArgs(userID, cipherIDs[lo:hi])
		if _, err := s.exec(ctx, `DELETE FROM archives WHERE user_uuid=? AND cipher_uuid IN (`+marks+`)`, args...); err != nil {
			return fmt.Errorf("clear archives: %w", err)
		}
		return nil
	})
}

// CipherCollection links a cipher to a collection.
type CipherCollection struct{ CipherID, CollectionID string }

// AddCiphersToCollections links each cipher to its collection, like
// AddCipherToCollection.
func (s *Store) AddCiphersToCollections(ctx context.Context, links []CipherCollection) error {
	return eachBatch(len(links), func(lo, hi int) error {
		args := make([]any, 0, (hi-lo)*2)
		for _, l := range links[lo:hi] {
			args = append(args, l.CipherID, l.CollectionID)
		}
		if _, err := s.exec(ctx, `INSERT INTO ciphers_collections (cipher_uuid, collection_uuid) VALUES `+valueRows(hi-lo, `(?,?)`)+
			` ON CONFLICT DO NOTHING`, args...); err != nil {
			return fmt.Errorf("add ciphers to collections: %w", err)
		}
		return nil
	})
}
