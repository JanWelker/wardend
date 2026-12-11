package store

import (
	"context"
	"fmt"

	"github.com/JanWelker/wardend/internal/model"
)

// This file is owned by the orgs module: groups and groups_users.

const groupCols = `uuid, organizations_uuid, name, access_all, external_id, creation_date, revision_date`

func scanGroup(r rowScanner) (*model.Group, error) {
	g := &model.Group{}
	if err := r.Scan(&g.ID, &g.OrgID, &g.Name, &g.AccessAll, &g.ExternalID, ts(&g.CreationDate), ts(&g.RevisionDate)); err != nil {
		return nil, notFound(err)
	}
	return g, nil
}

// CreateGroup inserts g.
func (s *Store) CreateGroup(ctx context.Context, g *model.Group) error {
	_, err := s.exec(ctx, `INSERT INTO groups (`+groupCols+`) VALUES (?,?,?,?,?,?,?)`,
		g.ID, g.OrgID, g.Name, g.AccessAll, g.ExternalID, tv(g.CreationDate), tv(g.RevisionDate))
	if err != nil {
		return fmt.Errorf("create group: %w", err)
	}
	return nil
}

// UpdateGroup writes name, access_all, external id and revision date.
func (s *Store) UpdateGroup(ctx context.Context, g *model.Group) error {
	n, err := s.exec(ctx, `UPDATE groups SET name=?, access_all=?, external_id=?, revision_date=?
		WHERE uuid=? AND organizations_uuid=?`, g.Name, g.AccessAll, g.ExternalID, tv(g.RevisionDate), g.ID, g.OrgID)
	if err != nil {
		return fmt.Errorf("update group: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetGroup returns group id of organization orgID.
func (s *Store) GetGroup(ctx context.Context, id, orgID string) (*model.Group, error) {
	return scanGroup(s.q.QueryRowContext(ctx, `SELECT `+groupCols+` FROM groups WHERE uuid=? AND organizations_uuid=?`,
		id, orgID))
}

// GetGroupByExternalID returns the group with externalID in orgID.
func (s *Store) GetGroupByExternalID(ctx context.Context, externalID, orgID string) (*model.Group, error) {
	return scanGroup(s.q.QueryRowContext(ctx, `SELECT `+groupCols+` FROM groups
		WHERE external_id=? AND organizations_uuid=? LIMIT 1`, externalID, orgID))
}

// ListOrgGroups returns the groups of the organization ordered by name.
func (s *Store) ListOrgGroups(ctx context.Context, orgID string) ([]*model.Group, error) {
	return collect(ctx, s, scanGroup, `SELECT `+groupCols+` FROM groups WHERE organizations_uuid=? ORDER BY name, uuid`, orgID)
}

// DeleteGroup deletes the group; its member and collection assignments cascade.
func (s *Store) DeleteGroup(ctx context.Context, id, orgID string) error {
	n, err := s.exec(ctx, `DELETE FROM groups WHERE uuid=? AND organizations_uuid=?`, id, orgID)
	if err != nil {
		return fmt.Errorf("delete group: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListGroupMemberIDs returns the membership ids in the group.
func (s *Store) ListGroupMemberIDs(ctx context.Context, groupID string) ([]string, error) {
	return queryStrings(ctx, s, `SELECT users_organizations_uuid FROM groups_users WHERE groups_uuid=?
		ORDER BY users_organizations_uuid`, groupID)
}

// ListMemberGroupIDs returns the ids of the groups the membership is in.
func (s *Store) ListMemberGroupIDs(ctx context.Context, memberID string) ([]string, error) {
	return queryStrings(ctx, s, `SELECT groups_uuid FROM groups_users WHERE users_organizations_uuid=?
		ORDER BY groups_uuid`, memberID)
}

// AddGroupMember adds the membership to the group (idempotent).
func (s *Store) AddGroupMember(ctx context.Context, groupID, memberID string) error {
	// Only a membership of the group's own organization can be added.
	_, err := s.exec(ctx, `INSERT INTO groups_users (groups_uuid, users_organizations_uuid)
		SELECT g.uuid, m.uuid FROM groups g JOIN users_organizations m ON m.org_uuid = g.organizations_uuid
		WHERE g.uuid=? AND m.uuid=?
		ON CONFLICT DO NOTHING`, groupID, memberID)
	return err
}

// DeleteGroupMembers removes every member of the group.
func (s *Store) DeleteGroupMembers(ctx context.Context, groupID string) error {
	_, err := s.exec(ctx, `DELETE FROM groups_users WHERE groups_uuid=?`, groupID)
	return err
}

// DeleteMemberGroups removes the membership from every group.
func (s *Store) DeleteMemberGroups(ctx context.Context, memberID string) error {
	_, err := s.exec(ctx, `DELETE FROM groups_users WHERE users_organizations_uuid=?`, memberID)
	return err
}

// MemberInFullAccessGroup reports whether the membership is in a group with
// access to all collections.
func (s *Store) MemberInFullAccessGroup(ctx context.Context, memberID string) (bool, error) {
	n, err := queryInt(ctx, s, `SELECT COUNT(*) FROM groups_users gu JOIN groups g ON g.uuid=gu.groups_uuid
		WHERE gu.users_organizations_uuid=? AND g.access_all=1`, memberID)
	return n > 0, err
}
