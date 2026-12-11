package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/JanWelker/wardend/internal/db"
)

// AdminUserRow is one line of the admin users overview.
type AdminUserRow struct {
	ID              string
	Email           string
	Name            string
	CreatedAt       time.Time
	LastActive      *time.Time // newest device activity, nil if the user never logged in
	VerifiedAt      *time.Time
	Enabled         bool
	HasPassword     bool
	Orgs            int
	Ciphers         int
	AttachmentBytes int64
	KDFType         int
	KDFIterations   int
	KDFMemory       *int
	KDFParallelism  *int
}

// AdminListUsers returns every user with the aggregates the admin overview
// shows. The list is unpaginated: self-hosted instances have few accounts and
// the page is only reachable by the instance operator.
func (s *Store) AdminListUsers(ctx context.Context) ([]AdminUserRow, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT u.uuid, u.email, u.name, u.created_at, u.enabled, u.verified_at,
		length(u.password_hash) > 0,
		(SELECT MAX(d.updated_at) FROM devices d WHERE d.user_uuid = u.uuid),
		(SELECT COUNT(*) FROM users_organizations m WHERE m.user_uuid = u.uuid),
		(SELECT COUNT(*) FROM ciphers c WHERE c.user_uuid = u.uuid),
		(SELECT COALESCE(SUM(a.file_size), 0) FROM attachments a JOIN ciphers c ON c.uuid = a.cipher_uuid WHERE c.user_uuid = u.uuid),
		u.client_kdf_type, u.client_kdf_iter, u.client_kdf_memory, u.client_kdf_parallelism
		FROM users u ORDER BY u.email`)
	if err != nil {
		return nil, fmt.Errorf("admin list users: %w", err)
	}
	defer rows.Close()
	var out []AdminUserRow
	for rows.Next() {
		var r AdminUserRow
		if err := rows.Scan(&r.ID, &r.Email, &r.Name, ts(&r.CreatedAt), &r.Enabled, nts(&r.VerifiedAt), &r.HasPassword,
			nts(&r.LastActive), &r.Orgs, &r.Ciphers, &r.AttachmentBytes,
			&r.KDFType, &r.KDFIterations, &r.KDFMemory, &r.KDFParallelism); err != nil {
			return nil, fmt.Errorf("admin list users: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AdminOrgRow is one line of the admin organizations overview.
type AdminOrgRow struct {
	ID              string
	Name            string
	BillingEmail    string
	Members         int
	Collections     int
	Ciphers         int
	AttachmentBytes int64
}

// AdminListOrgs returns every organization with its counts.
func (s *Store) AdminListOrgs(ctx context.Context) ([]AdminOrgRow, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT o.uuid, o.name, o.billing_email,
		(SELECT COUNT(*) FROM users_organizations m WHERE m.org_uuid = o.uuid),
		(SELECT COUNT(*) FROM collections c WHERE c.org_uuid = o.uuid),
		(SELECT COUNT(*) FROM ciphers c WHERE c.organization_uuid = o.uuid),
		(SELECT COALESCE(SUM(a.file_size), 0) FROM attachments a JOIN ciphers c ON c.uuid = a.cipher_uuid WHERE c.organization_uuid = o.uuid)
		FROM organizations o ORDER BY o.name, o.uuid`)
	if err != nil {
		return nil, fmt.Errorf("admin list orgs: %w", err)
	}
	defer rows.Close()
	var out []AdminOrgRow
	for rows.Next() {
		var r AdminOrgRow
		if err := rows.Scan(&r.ID, &r.Name, &r.BillingEmail, &r.Members, &r.Collections, &r.Ciphers, &r.AttachmentBytes); err != nil {
			return nil, fmt.Errorf("admin list orgs: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AdminGetOrgName returns the name of the organization, or ErrNotFound.
func (s *Store) AdminGetOrgName(ctx context.Context, id string) (string, error) {
	var name string
	err := s.q.QueryRowContext(ctx, `SELECT name FROM organizations WHERE uuid=?`, id).Scan(&name)
	return name, notFound(err)
}

func (s *Store) stringList(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// AdminListInvitations returns the emails with an open invitation.
func (s *Store) AdminListInvitations(ctx context.Context) ([]string, error) {
	return s.stringList(ctx, `SELECT email FROM invitations ORDER BY email`)
}

// AdminRemoveTwoFactor deletes every 2FA provider and the pending incomplete
// logins of the user, resets the recovery code and forgets the remember-me
// tokens of the user's devices, in one transaction. It returns the number of
// removed providers.
func (s *Store) AdminRemoveTwoFactor(ctx context.Context, userID string, now time.Time) (int64, error) {
	var removed int64
	err := s.Tx(ctx, func(tx *Store) error {
		n, err := tx.exec(ctx, `DELETE FROM twofactor WHERE user_uuid=?`, userID)
		if err != nil {
			return fmt.Errorf("remove two-factor: %w", err)
		}
		removed = n
		if _, err := tx.exec(ctx, `DELETE FROM twofactor_incomplete WHERE user_uuid=?`, userID); err != nil {
			return fmt.Errorf("remove incomplete two-factor: %w", err)
		}
		if err := tx.ClearTwoFactorRemember(ctx, userID); err != nil {
			return fmt.Errorf("clear remember tokens: %w", err)
		}
		_, err = tx.exec(ctx, `UPDATE users SET totp_recover=NULL, updated_at=?, row_version=row_version+1 WHERE uuid=?`, tv(now), userID)
		return err
	})
	return removed, err
}

// AdminPostgresInfo returns the size of the PostgreSQL database and the
// server version (admin diagnostics).
func (s *Store) AdminPostgresInfo(ctx context.Context) (size int64, version string, err error) {
	err = s.q.QueryRowContext(ctx, `SELECT pg_database_size(current_database()), current_setting('server_version')`).Scan(&size, &version)
	return size, version, err
}

// ErrBackupUnsupported is returned by AdminBackupTo on PostgreSQL, whose
// backups are pg_dump's or the database operator's job.
var ErrBackupUnsupported = errors.New("database backup from the admin panel needs SQLite; use pg_dump or the backups of your PostgreSQL operator")

// AdminBackupTo writes a consistent copy of the database to path with
// VACUUM INTO. path must not exist; the caller generates it (never from
// request data).
func (s *Store) AdminBackupTo(ctx context.Context, path string) error {
	if s.dialect == db.Postgres {
		return ErrBackupUnsupported
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, path); err != nil {
		return fmt.Errorf("backup database: %w", err)
	}
	return nil
}
