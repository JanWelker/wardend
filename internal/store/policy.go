package store

import (
	"context"
	"fmt"

	"github.com/JanWelker/wardend/internal/model"
)

// This file is owned by the orgs module: org_policies.

const policyCols = `uuid, org_uuid, atype, enabled, data, revision_date`

func scanPolicy(r rowScanner) (*model.OrgPolicy, error) {
	p := &model.OrgPolicy{}
	if err := r.Scan(&p.ID, &p.OrgID, &p.Type, &p.Enabled, &p.Data, ts(&p.RevisionDate)); err != nil {
		return nil, notFound(err)
	}
	return p, nil
}

// GetPolicy returns the policy of type t of the organization.
func (s *Store) GetPolicy(ctx context.Context, orgID string, t int) (*model.OrgPolicy, error) {
	return scanPolicy(s.q.QueryRowContext(ctx, `SELECT `+policyCols+` FROM org_policies WHERE org_uuid=? AND atype=?`,
		orgID, t))
}

// ListOrgPolicies returns the stored policies of the organization.
func (s *Store) ListOrgPolicies(ctx context.Context, orgID string) ([]*model.OrgPolicy, error) {
	return collect(ctx, s, scanPolicy, `SELECT `+policyCols+` FROM org_policies WHERE org_uuid=? ORDER BY atype`, orgID)
}

// UpsertPolicy stores p (unique per organization and type). p.ID is kept
// when a row exists already.
func (s *Store) UpsertPolicy(ctx context.Context, p *model.OrgPolicy) error {
	_, err := s.exec(ctx, `INSERT INTO org_policies (`+policyCols+`) VALUES (?,?,?,?,?,?)
		ON CONFLICT (org_uuid, atype) DO UPDATE SET enabled=excluded.enabled, data=excluded.data,
		revision_date=excluded.revision_date`, p.ID, p.OrgID, p.Type, p.Enabled, p.Data, tv(p.RevisionDate))
	if err != nil {
		return fmt.Errorf("upsert policy: %w", err)
	}
	cur, err := s.GetPolicy(ctx, p.OrgID, p.Type)
	if err != nil {
		return err
	}
	p.ID = cur.ID
	return nil
}

// UserPolicy is a policy together with the user's membership in its organization.
type UserPolicy struct {
	Policy       *model.OrgPolicy
	MemberType   int
	MemberStatus int
}

// ListUserPolicies returns the policies of every organization the user has
// a membership in with one of statuses, with that membership's type and
// status. With enabledType >= 0 only enabled policies of that type are returned.
func (s *Store) ListUserPolicies(ctx context.Context, userID string, enabledType int, statuses ...int) ([]*UserPolicy, error) {
	q := `SELECT p.uuid, p.org_uuid, p.atype, p.enabled, p.data, p.revision_date, m.atype, m.status
		FROM org_policies p JOIN users_organizations m ON m.org_uuid=p.org_uuid AND m.user_uuid=?
		WHERE m.status IN (`
	args := []any{userID}
	for i, st := range statuses {
		if i > 0 {
			q += ","
		}
		q += "?"
		args = append(args, st)
	}
	if len(statuses) == 0 {
		q += "NULL"
	}
	q += ")"
	if enabledType >= 0 {
		q += ` AND p.enabled=1 AND p.atype=?`
		args = append(args, enabledType)
	}
	q += ` ORDER BY p.org_uuid, p.atype`
	rows, err := s.q.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*UserPolicy
	for rows.Next() {
		p := &model.OrgPolicy{}
		up := &UserPolicy{Policy: p}
		if err := rows.Scan(&p.ID, &p.OrgID, &p.Type, &p.Enabled, &p.Data, ts(&p.RevisionDate),
			&up.MemberType, &up.MemberStatus); err != nil {
			return nil, err
		}
		out = append(out, up)
	}
	return out, rows.Err()
}
