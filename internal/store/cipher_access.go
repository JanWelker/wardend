package store

import (
	"context"
	"sync"

	"github.com/JanWelker/wardend/internal/model"
)

// Collection and cipher access: the one implementation of "which
// collections does user X reach in organization Y, and with which rights".
//
// Both the vault module (cipher access, sync, sharing, import) and the orgs
// module (collection routes, collection details in sync, admin console)
// decide access from the values loaded here, so they cannot disagree about
// who reaches what. The pure decisions that both need (full access, custom
// permissions, assignments, writable/manageable collections, the access
// shown in collection details) are methods of MemberAccess; module-specific
// decisions (cipher-level ranking in vault, admin console role rules in
// orgs) are built on top of them.
//
// Rules, ported from vaultwarden (collection.rs, cipher.rs):
//   - Only confirmed memberships grant anything. Invited, accepted and
//     revoked (-1, see migration 0300) members keep their users_collections
//     and groups_users rows; every query here joins users_organizations with
//     status = 2, so those rows count again only after a confirm/restore.
//   - An assignment only counts when the collection belongs to the
//     organization of the membership (and of the group): a crafted
//     users_collections / collections_groups row pointing at another
//     organization's collection grants nothing.
//   - A "My Items" collection (default_user_uuid) is only ever its owner's:
//     assignments of other users to it are ignored.
//   - Groups only count while groups are enabled, Custom role permissions
//     only while custom roles are enabled (AccessOptions).

// AccessOptions are the organization switches that change who reaches what.
// The orgs module owns the configuration (WARDEND_ORG_GROUPS_ENABLED,
// WARDEND_ORG_CUSTOM_ROLES) and installs it with SetAccessOptions at
// startup; every module reads it back through the Store.
type AccessOptions struct {
	Groups      bool
	CustomRoles bool
}

// DefaultAccessOptions are the orgs module's defaults, in effect until it
// installs its configuration.
var DefaultAccessOptions = AccessOptions{Groups: true}

// accessOptions maps a database handle to its AccessOptions. The options
// belong to the database (not to one *Store value) so that transaction
// stores, which share the handle, see them too.
var accessOptions sync.Map // *sql.DB -> AccessOptions; one entry per opened database

// SetAccessOptions installs the access options for this database.
func (s *Store) SetAccessOptions(o AccessOptions) { accessOptions.Store(s.db, o) }

// AccessOptions returns the access options of this database.
func (s *Store) AccessOptions() AccessOptions {
	if v, ok := accessOptions.Load(s.db); ok {
		o, _ := v.(AccessOptions)
		return o
	}
	return DefaultAccessOptions
}

// ValidMemberType reports whether t is a known membership type.
func ValidMemberType(t int) bool { return t >= model.MembershipOwner && t <= model.MembershipCustom }

// IsAdminType: Owner or Admin.
func IsAdminType(t int) bool { return t == model.MembershipOwner || t == model.MembershipAdmin }

// Confirmed reports whether m is a confirmed membership of a known type,
// the only kind that grants access.
func Confirmed(m *model.Membership) bool {
	return m != nil && m.Status == model.MembershipConfirmed && ValidMemberType(m.Type)
}

// FullAccess: a confirmed member who reaches every shared collection by
// role (Owner/Admin) or by the access_all flag (upstream has_full_access).
func FullAccess(m *model.Membership) bool {
	return Confirmed(m) && (m.AccessAll || IsAdminType(m.Type))
}

// AccessFlags are the restrictions of one collection assignment.
type AccessFlags struct {
	ReadOnly, HidePasswords, Manage bool
}

// Rank orders assignments like upstream's PermissionRank: manage 4, edit 2,
// view passwords 1. Where several assignments apply, the highest ranked one
// is used as a whole; flags of different assignments are never combined.
func (f AccessFlags) Rank() int {
	r := 0
	if f.Manage {
		r += 4
	}
	if !f.ReadOnly {
		r += 2
	}
	if !f.HidePasswords {
		r++
	}
	return r
}

// BestAccess returns the highest ranked of fs (the most restricted access
// for an empty list).
func BestAccess(fs []AccessFlags) AccessFlags {
	b := AccessFlags{ReadOnly: true, HidePasswords: true}
	for i, f := range fs {
		if i == 0 || f.Rank() > b.Rank() {
			b = f
		}
	}
	return b
}

// MemberAccess is everything about one membership that decides collection
// access. For a membership that is not confirmed it holds no assignments
// and every method answers "no".
type MemberAccess struct {
	Member    *model.Membership
	Opts      AccessOptions
	GroupFull bool                     // in a group with access to all collections
	Direct    map[string]AccessFlags   // collection id -> own assignment
	Groups    map[string][]AccessFlags // collection id -> assignments of the member's groups
	MyItems   map[string]bool          // assigned collections that are the member's My Items
}

func newMemberAccess(m *model.Membership, o AccessOptions) *MemberAccess {
	return &MemberAccess{Member: m, Opts: o, Direct: map[string]AccessFlags{}, Groups: map[string][]AccessFlags{},
		MyItems: map[string]bool{}}
}

func (a *MemberAccess) ok() bool { return a != nil && Confirmed(a.Member) }

// FullAccess: Owner/Admin or access_all (see FullAccess).
func (a *MemberAccess) FullAccess() bool { return a.ok() && FullAccess(a.Member) }

// OrgWide: the member reaches every shared collection in their own vault:
// the access_all flag or a group with access to all collections. Unlike
// FullAccess, the Owner/Admin role alone does not count (upstream's
// find_by_user_uuid and the visible_only cipher listing).
func (a *MemberAccess) OrgWide() bool { return a.ok() && (a.Member.AccessAll || a.GroupFull) }

// CustomPerm reports whether the member is a Custom member holding the
// permission granted (one of the Membership permission fields), while custom
// roles are enabled.
func (a *MemberAccess) CustomPerm(granted bool) bool {
	return a.ok() && a.Opts.CustomRoles && a.Member.Type == model.MembershipCustom && granted
}

// CanEditAny: may edit every collection and its items in the admin console
// (full access, or Custom with "edit any collection").
func (a *MemberAccess) CanEditAny() bool {
	return a.FullAccess() || a.CustomPerm(a.ok() && a.Member.EditAnyCollection)
}

// CanListAll: may list every cipher of the organization (organization
// details, reports, export).
func (a *MemberAccess) CanListAll() bool {
	if a.CanEditAny() {
		return true
	}
	return a.ok() && (a.CustomPerm(a.Member.AccessImportExport) || a.CustomPerm(a.Member.AccessReports))
}

// CanCreateCollections: may create collections, as upstream's
// organization import (Owner/Admin, access_all, Custom with "create new
// collections" or "import/export").
func (a *MemberAccess) CanCreateCollections() bool {
	return a.FullAccess() || (a.ok() && (a.CustomPerm(a.Member.CreateNewCollections) || a.CustomPerm(a.Member.AccessImportExport)))
}

// Assigned returns the member's effective assignment to the collection: the
// own one, or else the highest ranked group one.
func (a *MemberAccess) Assigned(colID string) (AccessFlags, bool) {
	if !a.ok() {
		return AccessFlags{}, false
	}
	if f, ok := a.Direct[colID]; ok {
		return f, true
	}
	if gs := a.Groups[colID]; len(gs) > 0 {
		return BestAccess(gs), true
	}
	return AccessFlags{}, false
}

// ExplicitManage: the manage option on the shared collection, directly or
// through a group (upstream find_explicitly_manageable_by_user). An own
// assignment without manage overrides the groups' manage option, except for
// Managers. Neither the role nor access_all count here, and My Items
// collections never do.
func (a *MemberAccess) ExplicitManage(colID string) bool {
	if !a.ok() || a.MyItems[colID] {
		return false
	}
	d, direct := a.Direct[colID]
	if direct && d.Manage {
		return true
	}
	if direct && a.Member.Type != model.MembershipManager {
		return false
	}
	for _, g := range a.Groups[colID] {
		if g.Manage {
			return true
		}
	}
	return false
}

// AnyExplicitManage: ExplicitManage holds for some shared collection.
func (a *MemberAccess) AnyExplicitManage() bool {
	if !a.ok() {
		return false
	}
	for id := range a.Direct {
		if a.ExplicitManage(id) {
			return true
		}
	}
	for id := range a.Groups {
		if a.ExplicitManage(id) {
			return true
		}
	}
	return false
}

// Writable reports whether the member may put items into, or take them out
// of, the collection (upstream is_writable_by_user). A My Items collection
// is writable by its owner only; admin rights and access_all do not reach
// into it.
func (a *MemberAccess) Writable(col *model.Collection) bool {
	if !a.ok() || col == nil || col.OrgID != a.Member.OrgID {
		return false
	}
	if col.DefaultUserID != nil {
		return *col.DefaultUserID == a.Member.UserID
	}
	if IsAdminType(a.Member.Type) || a.Member.AccessAll || a.GroupFull {
		return true
	}
	if f, ok := a.Direct[col.ID]; ok {
		return !f.ReadOnly
	}
	for _, g := range a.Groups[col.ID] {
		if !g.ReadOnly {
			return true
		}
	}
	return false
}

// MayAssignInto reports whether the member may put items into col at all as
// far as My Items is concerned: a shared collection passes (its own write
// rules apply separately), another member's My Items never does, whatever the
// member's role or "edit any collection" right. Every path that assigns
// ciphers to collections in bulk (import, share, collection updates) checks
// this one rule.
func (a *MemberAccess) MayAssignInto(col *model.Collection) bool {
	if col == nil {
		return false
	}
	if col.DefaultUserID == nil {
		return true
	}
	return a.ok() && col.OrgID == a.Member.OrgID && *col.DefaultUserID == a.Member.UserID
}

// InVault reports whether the collection is in the member's own vault (the
// "collections" of /api/sync and GET /api/collections, upstream
// find_by_user_uuid): assigned directly or through a group, or reached
// through access_all or a group with access to all collections. A My Items
// collection is only ever its owner's.
//
// Owners and Admins without access_all only see the collections they are
// assigned to there, like upstream; they reach the others in the admin
// console.
func (a *MemberAccess) InVault(col *model.Collection) bool {
	if !a.ok() || col == nil || col.OrgID != a.Member.OrgID {
		return false
	}
	if col.DefaultUserID != nil {
		return *col.DefaultUserID == a.Member.UserID
	}
	_, assigned := a.Assigned(col.ID)
	return assigned || a.OrgWide()
}

// DetailsAccess is the access the clients are told about in a collection's
// details (upstream to_json_details): full access by role or access_all
// has no restrictions and manages for Owners, Admins and Managers; else the
// effective assignment, which a Manager manages when it has full read/write
// access; else no restrictions and no manage.
func (a *MemberAccess) DetailsAccess(col *model.Collection) AccessFlags {
	if !a.ok() || col == nil || col.OrgID != a.Member.OrgID {
		return AccessFlags{ReadOnly: true, HidePasswords: true}
	}
	m := a.Member
	if col.DefaultUserID != nil && *col.DefaultUserID == m.UserID {
		// The owner of a My Items collection, its only member, manages it.
		return AccessFlags{Manage: true}
	}
	if FullAccess(m) {
		return AccessFlags{Manage: m.Type != model.MembershipUser && m.Type != model.MembershipCustom}
	}
	f, ok := a.Assigned(col.ID)
	if !ok {
		return AccessFlags{}
	}
	if m.Type == model.MembershipManager && !f.ReadOnly && !f.HidePasswords {
		f.Manage = true
	}
	return f
}

// Details is DetailsAccess together with InVault.
func (a *MemberAccess) Details(col *model.Collection) (AccessFlags, bool) {
	return a.DetailsAccess(col), a.InVault(col)
}

// UserAccess is a user's access over all their confirmed memberships.
type UserAccess struct {
	UserID  string
	Members map[string]*MemberAccess // org id -> confirmed membership
}

// CollectionGrants returns the user's own assignment and the group
// assignments of the collection, in whichever organization it is.
func (u *UserAccess) CollectionGrants(colID string) (own *AccessFlags, groups []AccessFlags) {
	for _, m := range u.Members {
		if f, ok := m.Direct[colID]; ok {
			return &f, m.Groups[colID]
		}
		if gs, ok := m.Groups[colID]; ok {
			return nil, gs
		}
	}
	return nil, nil
}

// VisibleOrgCipher reports whether an organization cipher with the given
// collection links belongs in the user's own vault (sync, cipher list):
// org-wide access (access_all or a full-access group) shows it unless it is
// only in My Items collections; otherwise an assignment to one of its
// collections, own or through a group, does. Owners and Admins without
// access_all see only assigned collections there, as upstream. The vault
// module and the event collector both use this rule.
func (u *UserAccess) VisibleOrgCipher(orgID string, links []VaultCipherCollection) bool {
	m := u.Members[orgID]
	if m == nil {
		return false
	}
	myItemsOnly := len(links) > 0
	for _, l := range links {
		if l.DefaultUserID == nil {
			myItemsOnly = false
		}
	}
	if m.OrgWide() && !myItemsOnly {
		return true
	}
	for _, l := range links {
		if own, groups := u.CollectionGrants(l.CollectionID); own != nil || len(groups) > 0 {
			return true
		}
	}
	return false
}

// ---- loading ----

// Every query below names users_organizations "m", so one membership filter
// applies to all of them.

const accessMembersSQL = `SELECT ` + memberColsM + ` FROM users_organizations m
	WHERE m.status=2 AND m.atype IN (0,1,2,3,4)`

// Direct assignments: the collection must belong to the organization of the
// (confirmed) membership, and a My Items collection only counts for its owner.
const accessUserGrantsSQL = `SELECT m.user_uuid, m.org_uuid, uc.collection_uuid, uc.read_only, uc.hide_passwords, uc.manage,
	c.default_user_uuid IS NOT NULL
	FROM users_collections uc
	JOIN collections c ON c.uuid=uc.collection_uuid
	JOIN users_organizations m ON m.user_uuid=uc.user_uuid AND m.org_uuid=c.org_uuid
	WHERE m.status=2 AND (c.default_user_uuid IS NULL OR c.default_user_uuid=m.user_uuid)`

// Group assignments: group, collection and membership in one organization.
const accessGroupGrantsSQL = `SELECT m.user_uuid, m.org_uuid, cg.collections_uuid, cg.read_only, cg.hide_passwords, cg.manage,
	c.default_user_uuid IS NOT NULL
	FROM collections_groups cg
	JOIN groups g ON g.uuid=cg.groups_uuid
	JOIN collections c ON c.uuid=cg.collections_uuid AND c.org_uuid=g.organizations_uuid
	JOIN groups_users gu ON gu.groups_uuid=g.uuid
	JOIN users_organizations m ON m.uuid=gu.users_organizations_uuid AND m.org_uuid=g.organizations_uuid
	WHERE m.status=2 AND (c.default_user_uuid IS NULL OR c.default_user_uuid=m.user_uuid)`

// Groups with access to all collections.
const accessGroupFullSQL = `SELECT DISTINCT m.user_uuid, m.org_uuid FROM groups g
	JOIN groups_users gu ON gu.groups_uuid=g.uuid
	JOIN users_organizations m ON m.uuid=gu.users_organizations_uuid AND m.org_uuid=g.organizations_uuid
	WHERE m.status=2 AND g.access_all=1`

type accessGrant struct {
	userID, orgID, colID string
	f                    AccessFlags
	myItems              bool
}

func (s *Store) accessGrants(ctx context.Context, q string, args ...any) ([]accessGrant, error) {
	rows, err := s.q.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []accessGrant
	for rows.Next() {
		var g accessGrant
		if err := rows.Scan(&g.userID, &g.orgID, &g.colID, &g.f.ReadOnly, &g.f.HidePasswords, &g.f.Manage, &g.myItems); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// loadAccess loads the access of every confirmed membership matching the
// filter (a condition on "m" with its arguments), keyed by user id.
func (s *Store) loadAccess(ctx context.Context, filter string, args ...any) (map[string]*UserAccess, error) {
	opts := s.AccessOptions()
	ms, err := collect(ctx, s, scanMembership, accessMembersSQL+` AND `+filter, args...)
	if err != nil {
		return nil, err
	}
	out := map[string]*UserAccess{}
	get := func(userID, orgID string) *MemberAccess {
		if ua := out[userID]; ua != nil {
			return ua.Members[orgID]
		}
		return nil
	}
	for _, m := range ms {
		ua := out[m.UserID]
		if ua == nil {
			ua = &UserAccess{UserID: m.UserID, Members: map[string]*MemberAccess{}}
			out[m.UserID] = ua
		}
		ua.Members[m.OrgID] = newMemberAccess(m, opts)
	}
	if len(ms) == 0 {
		return out, nil
	}
	direct, err := s.accessGrants(ctx, accessUserGrantsSQL+` AND `+filter, args...)
	if err != nil {
		return nil, err
	}
	for _, g := range direct {
		if ma := get(g.userID, g.orgID); ma != nil {
			ma.Direct[g.colID] = g.f
			ma.MyItems[g.colID] = g.myItems
		}
	}
	if !opts.Groups {
		return out, nil
	}
	viaGroups, err := s.accessGrants(ctx, accessGroupGrantsSQL+` AND `+filter, args...)
	if err != nil {
		return nil, err
	}
	for _, g := range viaGroups {
		if ma := get(g.userID, g.orgID); ma != nil {
			ma.Groups[g.colID] = append(ma.Groups[g.colID], g.f)
			ma.MyItems[g.colID] = g.myItems
		}
	}
	rows, err := s.q.QueryContext(ctx, accessGroupFullSQL+` AND `+filter, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var userID, orgID string
		if err := rows.Scan(&userID, &orgID); err != nil {
			return nil, err
		}
		if ma := get(userID, orgID); ma != nil {
			ma.GroupFull = true
		}
	}
	return out, rows.Err()
}

// LoadUserAccess returns the user's access over all confirmed memberships.
func (s *Store) LoadUserAccess(ctx context.Context, userID string) (*UserAccess, error) {
	all, err := s.loadAccess(ctx, `m.user_uuid=?`, userID)
	if err != nil {
		return nil, err
	}
	if ua := all[userID]; ua != nil {
		return ua, nil
	}
	return &UserAccess{UserID: userID, Members: map[string]*MemberAccess{}}, nil
}

// LoadOrgAccess returns the access of every confirmed member of the
// organization, keyed by user id.
func (s *Store) LoadOrgAccess(ctx context.Context, orgID string) (map[string]*UserAccess, error) {
	return s.loadAccess(ctx, `m.org_uuid=?`, orgID)
}

// LoadMemberAccess returns the access of membership m. For a membership
// that is not confirmed (or no longer exists as such) the result grants
// nothing.
func (s *Store) LoadMemberAccess(ctx context.Context, m *model.Membership) (*MemberAccess, error) {
	if !Confirmed(m) {
		return newMemberAccess(m, s.AccessOptions()), nil
	}
	all, err := s.loadAccess(ctx, `m.uuid=? AND m.org_uuid=?`, m.ID, m.OrgID)
	if err != nil {
		return nil, err
	}
	if ua := all[m.UserID]; ua != nil && ua.Members[m.OrgID] != nil {
		ma := ua.Members[m.OrgID]
		ma.Member = m
		return ma, nil
	}
	// Not confirmed in the database (any more): nothing.
	return newMemberAccess(&model.Membership{}, s.AccessOptions()), nil
}

// ---- compatibility for existing store tests ----

// VaultConfirmedMemberships returns the user's confirmed memberships.
func (s *Store) VaultConfirmedMemberships(ctx context.Context, userID string) ([]*model.Membership, error) {
	return collect(ctx, s, scanMembership, accessMembersSQL+` AND m.user_uuid=?`, userID)
}

// VaultGrant is one collection assignment of a user, directly or through a group.
type VaultGrant struct {
	UserID, OrgID, CollectionID     string
	ReadOnly, HidePasswords, Manage bool
}

// VaultUserGrants returns the user's direct collection assignments that
// count (see accessUserGrantsSQL).
func (s *Store) VaultUserGrants(ctx context.Context, userID string) ([]VaultGrant, error) {
	gs, err := s.accessGrants(ctx, accessUserGrantsSQL+` AND m.user_uuid=?`, userID)
	if err != nil {
		return nil, err
	}
	out := make([]VaultGrant, 0, len(gs))
	for _, g := range gs {
		out = append(out, VaultGrant{g.userID, g.orgID, g.colID, g.f.ReadOnly, g.f.HidePasswords, g.f.Manage})
	}
	return out, nil
}

// VaultGetCollection is GetCollection.
func (s *Store) VaultGetCollection(ctx context.Context, id, orgID string) (*model.Collection, error) {
	return s.GetCollection(ctx, id, orgID)
}

// vaultStrings returns the single text column of every row (used by the
// vault's other store files).
func vaultStrings(ctx context.Context, s *Store, q string, args ...any) ([]string, error) {
	return queryStrings(ctx, s, q, args...)
}
