package store

import (
	"context"
	"fmt"
	"strings"

	"github.com/JanWelker/wardend/internal/model"
)

// This file is owned by the orgs module: collections, users_collections and
// collections_groups.

// Limits of a collection, shared by every module that creates one (the
// orgs collection routes and the vault's organization import).
const (
	MaxCollectionNameLen = 1000 // the encrypted name (EncString)
	MaxExternalIDLen     = 300
)

// NormalizeExternalID trims an external id and turns an empty one into nil,
// like upstream's set_external_id (no empty strings in the database).
func NormalizeExternalID(s *string) *string {
	if s == nil || strings.TrimSpace(*s) == "" {
		return nil
	}
	v := strings.TrimSpace(*s)
	return &v
}

const collectionCols = `uuid, org_uuid, name, external_id, default_user_uuid, default_user_collection_email`

func scanCollection(r rowScanner) (*model.Collection, error) {
	c := &model.Collection{}
	if err := r.Scan(&c.ID, &c.OrgID, &c.Name, &c.ExternalID, &c.DefaultUserID, &c.DefaultUserCollectionEmail); err != nil {
		return nil, notFound(err)
	}
	return c, nil
}

// CollectionAccess is one access assignment: of a member or group (ID) to a
// collection (CollectionID).
type CollectionAccess struct {
	CollectionID  string
	ID            string // membership id, group id, or collection id for per-member listings
	ReadOnly      bool
	HidePasswords bool
	Manage        bool
}

func scanAccess(r rowScanner) (*CollectionAccess, error) {
	a := &CollectionAccess{}
	if err := r.Scan(&a.CollectionID, &a.ID, &a.ReadOnly, &a.HidePasswords, &a.Manage); err != nil {
		return nil, err
	}
	return a, nil
}

// CreateCollection inserts c.
func (s *Store) CreateCollection(ctx context.Context, c *model.Collection) error {
	_, err := s.exec(ctx, `INSERT INTO collections (`+collectionCols+`) VALUES (?,?,?,?,?,?)`,
		c.ID, c.OrgID, c.Name, c.ExternalID, c.DefaultUserID, c.DefaultUserCollectionEmail)
	if err != nil {
		return fmt.Errorf("create collection: %w", err)
	}
	return nil
}

// UpdateCollection writes name and external id of c (matched by id and organization).
func (s *Store) UpdateCollection(ctx context.Context, c *model.Collection) error {
	n, err := s.exec(ctx, `UPDATE collections SET name=?, external_id=? WHERE uuid=? AND org_uuid=?`,
		c.Name, c.ExternalID, c.ID, c.OrgID)
	if err != nil {
		return fmt.Errorf("update collection: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetCollection returns collection id of organization orgID.
func (s *Store) GetCollection(ctx context.Context, id, orgID string) (*model.Collection, error) {
	return scanCollection(s.q.QueryRowContext(ctx, `SELECT `+collectionCols+` FROM collections
		WHERE uuid=? AND org_uuid=?`, id, orgID))
}

// ListOrgCollections returns the collections of the organization ordered by id.
func (s *Store) ListOrgCollections(ctx context.Context, orgID string) ([]*model.Collection, error) {
	return collect(ctx, s, scanCollection, `SELECT `+collectionCols+` FROM collections WHERE org_uuid=? ORDER BY uuid`, orgID)
}

// GetCollectionByExternalID returns the collection with externalID in orgID.
func (s *Store) GetCollectionByExternalID(ctx context.Context, externalID, orgID string) (*model.Collection, error) {
	return scanCollection(s.q.QueryRowContext(ctx, `SELECT `+collectionCols+` FROM collections
		WHERE external_id=? AND org_uuid=? LIMIT 1`, externalID, orgID))
}

// DeleteCollection deletes the collection; cipher, user and group
// assignments cascade. Ciphers that were only in it stay in the organization.
func (s *Store) DeleteCollection(ctx context.Context, id, orgID string) error {
	n, err := s.exec(ctx, `DELETE FROM collections WHERE uuid=? AND org_uuid=?`, id, orgID)
	if err != nil {
		return fmt.Errorf("delete collection: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- member assignments (users_collections) ----

// ListCollectionMemberAccess returns the direct member assignments of a
// collection, with ID set to the membership id.
func (s *Store) ListCollectionMemberAccess(ctx context.Context, orgID, colID string) ([]*CollectionAccess, error) {
	return collect(ctx, s, scanAccess, `SELECT cu.collection_uuid, m.uuid, cu.read_only, cu.hide_passwords, cu.manage
		FROM users_collections cu JOIN users_organizations m ON m.user_uuid=cu.user_uuid AND m.org_uuid=?
		WHERE cu.collection_uuid=? ORDER BY m.uuid`, orgID, colID)
}

// ListOrgCollectionMemberAccess returns every direct member assignment in the
// organization, with ID set to the membership id.
func (s *Store) ListOrgCollectionMemberAccess(ctx context.Context, orgID string) ([]*CollectionAccess, error) {
	return collect(ctx, s, scanAccess, `SELECT cu.collection_uuid, m.uuid, cu.read_only, cu.hide_passwords, cu.manage
		FROM users_collections cu JOIN collections c ON c.uuid=cu.collection_uuid
		JOIN users_organizations m ON m.user_uuid=cu.user_uuid AND m.org_uuid=c.org_uuid
		WHERE c.org_uuid=? ORDER BY cu.collection_uuid, m.uuid`, orgID)
}

// ListUserCollectionAccess returns the user's direct assignments to
// collections of the organization, with ID set to the collection id.
func (s *Store) ListUserCollectionAccess(ctx context.Context, userID, orgID string) ([]*CollectionAccess, error) {
	return collect(ctx, s, scanAccess, `SELECT cu.collection_uuid, cu.collection_uuid, cu.read_only, cu.hide_passwords,
		cu.manage FROM users_collections cu JOIN collections c ON c.uuid=cu.collection_uuid
		WHERE cu.user_uuid=? AND c.org_uuid=? ORDER BY cu.collection_uuid`, userID, orgID)
}

// UpsertCollectionUser stores one direct assignment.
func (s *Store) UpsertCollectionUser(ctx context.Context, cu *model.CollectionUser) error {
	_, err := s.exec(ctx, `INSERT INTO users_collections (user_uuid, collection_uuid, read_only, hide_passwords, manage)
		VALUES (?,?,?,?,?) ON CONFLICT (user_uuid, collection_uuid) DO UPDATE SET read_only=excluded.read_only,
		hide_passwords=excluded.hide_passwords, manage=excluded.manage`,
		cu.UserID, cu.CollectionID, cu.ReadOnly, cu.HidePasswords, cu.Manage)
	if err != nil {
		return fmt.Errorf("upsert collection user: %w", err)
	}
	return nil
}

// DeleteCollectionUsers removes every direct assignment of the collection.
func (s *Store) DeleteCollectionUsers(ctx context.Context, colID string) error {
	_, err := s.exec(ctx, `DELETE FROM users_collections WHERE collection_uuid=?`, colID)
	return err
}

// DeleteUserCollectionsInOrg removes the user's direct assignments to the
// organization's collections, except the user's own default collection.
func (s *Store) DeleteUserCollectionsInOrg(ctx context.Context, userID, orgID string) error {
	_, err := s.exec(ctx, `DELETE FROM users_collections WHERE user_uuid=? AND collection_uuid IN
		(SELECT uuid FROM collections WHERE org_uuid=? AND (default_user_uuid IS NULL OR default_user_uuid<>?))`,
		userID, orgID, userID)
	return err
}

// ---- group assignments (collections_groups) ----

// ListCollectionGroupAccess returns the group assignments of a collection,
// with ID set to the group id.
func (s *Store) ListCollectionGroupAccess(ctx context.Context, colID string) ([]*CollectionAccess, error) {
	return collect(ctx, s, scanAccess, `SELECT collections_uuid, groups_uuid, read_only, hide_passwords, manage
		FROM collections_groups WHERE collections_uuid=? ORDER BY groups_uuid`, colID)
}

// ListOrgCollectionGroupAccess returns every group assignment of the
// organization, with ID set to the group id.
func (s *Store) ListOrgCollectionGroupAccess(ctx context.Context, orgID string) ([]*CollectionAccess, error) {
	return collect(ctx, s, scanAccess, `SELECT cg.collections_uuid, cg.groups_uuid, cg.read_only, cg.hide_passwords,
		cg.manage FROM collections_groups cg JOIN groups g ON g.uuid=cg.groups_uuid
		WHERE g.organizations_uuid=? ORDER BY cg.collections_uuid, cg.groups_uuid`, orgID)
}

// ListGroupCollectionAccess returns the collections of a group, with ID set
// to the collection id.
func (s *Store) ListGroupCollectionAccess(ctx context.Context, groupID string) ([]*CollectionAccess, error) {
	return collect(ctx, s, scanAccess, `SELECT collections_uuid, collections_uuid, read_only, hide_passwords, manage
		FROM collections_groups WHERE groups_uuid=? ORDER BY collections_uuid`, groupID)
}

// ListMemberGroupCollectionAccess returns the collection assignments the
// member gets through groups, with ID set to the group id. A collection can
// appear more than once (several groups).
func (s *Store) ListMemberGroupCollectionAccess(ctx context.Context, memberID string) ([]*CollectionAccess, error) {
	return collect(ctx, s, scanAccess, `SELECT cg.collections_uuid, cg.groups_uuid, cg.read_only, cg.hide_passwords,
		cg.manage FROM collections_groups cg JOIN groups_users gu ON gu.groups_uuid=cg.groups_uuid
		WHERE gu.users_organizations_uuid=? ORDER BY cg.collections_uuid`, memberID)
}

// UpsertCollectionGroup stores one group assignment.
func (s *Store) UpsertCollectionGroup(ctx context.Context, cg *model.CollectionGroup) error {
	_, err := s.exec(ctx, `INSERT INTO collections_groups (collections_uuid, groups_uuid, read_only, hide_passwords, manage)
		VALUES (?,?,?,?,?) ON CONFLICT (collections_uuid, groups_uuid) DO UPDATE SET read_only=excluded.read_only,
		hide_passwords=excluded.hide_passwords, manage=excluded.manage`,
		cg.CollectionID, cg.GroupID, cg.ReadOnly, cg.HidePasswords, cg.Manage)
	if err != nil {
		return fmt.Errorf("upsert collection group: %w", err)
	}
	return nil
}

// DeleteCollectionGroups removes every group assignment of the collection.
func (s *Store) DeleteCollectionGroups(ctx context.Context, colID string) error {
	_, err := s.exec(ctx, `DELETE FROM collections_groups WHERE collections_uuid=?`, colID)
	return err
}

// DeleteGroupCollections removes every collection assignment of the group.
func (s *Store) DeleteGroupCollections(ctx context.Context, groupID string) error {
	_, err := s.exec(ctx, `DELETE FROM collections_groups WHERE groups_uuid=?`, groupID)
	return err
}

// CollectionMemberUserIDs returns the users who may see the collection
// through a direct or group assignment or access to all collections
// (confirmed members only). Used to bump revision dates.
func (s *Store) CollectionMemberUserIDs(ctx context.Context, orgID, colID string) ([]string, error) {
	return queryStrings(ctx, s, `SELECT DISTINCT m.user_uuid FROM users_organizations m
		WHERE m.org_uuid=? AND m.status=2 AND (m.access_all=1 OR m.atype IN (0,1)
		OR EXISTS (SELECT 1 FROM users_collections cu WHERE cu.user_uuid=m.user_uuid AND cu.collection_uuid=?)
		OR EXISTS (SELECT 1 FROM groups_users gu JOIN groups g ON g.uuid=gu.groups_uuid
			WHERE gu.users_organizations_uuid=m.uuid AND (g.access_all=1
			OR EXISTS (SELECT 1 FROM collections_groups cg WHERE cg.groups_uuid=g.uuid AND cg.collections_uuid=?))))`,
		orgID, colID, colID)
}
