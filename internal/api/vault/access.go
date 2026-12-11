package vault

import (
	"context"
	"fmt"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Cipher access, ported from vaultwarden's Cipher::get_access_grants and
// friends (upstream: the CipherDetails_* stored procedures).
//
// Who reaches which collection, with which flags, is decided in one place
// shared with the orgs module: store.MemberAccess (internal/store/
// cipher_access.go). This file only adds what is specific to ciphers.
//
// A personal cipher is reachable by its owner only. An organization cipher
// is reachable through a confirmed membership of its organization:
//   - organization-wide: owners and admins, members with access_all, and
//     members of a group with access_all reach every cipher without
//     restrictions, except ciphers that are only in other members' "My
//     Items" collections;
//   - per collection: the member's own assignment, or else the assignments
//     of their groups, each with read-only / hide-passwords / manage flags.
//
// The flags of several assignments are not merged flag by flag: like
// upstream, the highest-ranked assignment decides what the client is told
// (rank: manage > can edit > can see passwords), while "may edit" holds if
// any assignment allows writing.

// scope is the access a route is authorized with: the user's own vault, or
// the administrative ("/admin") routes, where members who may edit any
// collection reach every cipher of the organization.
type scope int

const (
	scopeUser scope = iota
	scopeAdmin
)

// flags are one assignment's restrictions.
type flags = store.AccessFlags

var fullFlags = flags{Manage: true}

func isAdminType(t int) bool { return store.IsAdminType(t) }

// fullAccess: the member reaches every cipher in their own vault.
func fullAccess(m *store.MemberAccess) bool { return m.FullAccess() }

// canEditAny: the member may edit every cipher in the admin console. A
// Custom member with "edit any collection" gets this (while custom roles
// are enabled), but not fullAccess.
func canEditAny(m *store.MemberAccess) bool { return m.CanEditAny() }

// canListAll: the member may list every cipher of the organization
// (organization-details, reports, export).
func canListAll(m *store.MemberAccess) bool { return m.CanListAll() }

func (s scope) reachesAll(m *store.MemberAccess) bool {
	if s == scopeAdmin {
		return canEditAny(m)
	}
	return fullAccess(m)
}

// colAccess is one collection of a cipher as the user sees it.
type colAccess struct {
	ID string
	// Default is set for a "My Items" collection (default_user_uuid).
	Default bool
	// DefaultOwner is the user whose My Items collection this is.
	DefaultOwner string
	User         *flags  // the user's own assignment
	Groups       []flags // the assignments of the user's groups
}

// userAccess is everything about one user that decides cipher access,
// loaded once per request (or per member when computing who is affected).
// Members holds the confirmed memberships by organization id.
type userAccess struct {
	*store.UserAccess
}

func loadUserAccess(ctx context.Context, s *store.Store, userID string) (*userAccess, error) {
	ua, err := s.LoadUserAccess(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("load access: %w", err)
	}
	return &userAccess{ua}, nil
}

// loadOrgAccess returns the userAccess, limited to orgID, of every
// confirmed member of the organization.
func loadOrgAccess(ctx context.Context, s *store.Store, orgID string) (map[string]*userAccess, error) {
	all, err := s.LoadOrgAccess(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("load org access: %w", err)
	}
	out := make(map[string]*userAccess, len(all))
	for id, ua := range all {
		out[id] = &userAccess{ua}
	}
	return out, nil
}

// groupFull: a group gives the user access to all collections of orgID.
func (ua *userAccess) groupFull(orgID string) bool {
	m := ua.Members[orgID]
	return m != nil && m.GroupFull
}

// cipherCols turns the collection links of a cipher into colAccess for ua.
func (ua *userAccess) cipherCols(links []store.VaultCipherCollection) []colAccess {
	out := make([]colAccess, 0, len(links))
	for _, l := range links {
		c := colAccess{ID: l.CollectionID, Default: l.DefaultUserID != nil}
		if l.DefaultUserID != nil {
			c.DefaultOwner = *l.DefaultUserID
		}
		c.User, c.Groups = ua.CollectionGrants(l.CollectionID)
		out = append(out, c)
	}
	return out
}

// myItemsOnly: the cipher is in collections, all of them My Items ones.
func myItemsOnly(cols []colAccess) bool {
	if len(cols) == 0 {
		return false
	}
	for _, c := range cols {
		if !c.Default {
			return false
		}
	}
	return true
}

// cipherAccess is the access of one user to one cipher.
type cipherAccess struct {
	grants []flags // nil: no access
}

func (a cipherAccess) ok() bool { return a.grants != nil }

// best is the highest-ranked assignment (what clients are told).
func (a cipherAccess) best() flags { return store.BestAccess(a.grants) }

// writable: any assignment allows editing (upstream Cipher_ReadCanEditByIdUserId).
func (a cipherAccess) writable() bool {
	for _, g := range a.grants {
		if !g.ReadOnly {
			return true
		}
	}
	return false
}

// deletable: the best assignment may edit or manage (NormalCipherPermissions.CanDelete).
func (a cipherAccess) deletable() bool {
	if !a.ok() {
		return false
	}
	b := a.best()
	return !b.ReadOnly || b.Manage
}

// collectionsEditable: may change the cipher's collections: some assignment
// writes and the best one shows passwords, so hidden passwords cannot be
// revealed by moving the cipher into a collection with fewer restrictions.
func (a cipherAccess) collectionsEditable() bool {
	return a.writable() && !a.best().HidePasswords
}

// access computes the user's access to cipher c with the given collection links.
func (ua *userAccess) access(c *model.Cipher, cols []colAccess, sc scope) cipherAccess {
	if c.UserID != nil {
		if *c.UserID == ua.UserID {
			return cipherAccess{grants: []flags{fullFlags}}
		}
		return cipherAccess{}
	}
	if c.OrgID == nil {
		return cipherAccess{}
	}
	m := ua.Members[*c.OrgID]
	if m == nil {
		return cipherAccess{}
	}
	reaches := sc.reachesAll(m)
	if (reaches && sc == scopeAdmin) || ((reaches || ua.groupFull(*c.OrgID)) && !myItemsOnly(cols)) {
		return cipherAccess{grants: []flags{fullFlags}}
	}
	var grants []flags
	for _, col := range cols {
		if col.User != nil {
			grants = append(grants, *col.User)
		} else {
			grants = append(grants, col.Groups...)
		}
	}
	return cipherAccess{grants: grants}
}

// visible reports whether the cipher belongs in the user's own vault (sync,
// cipher list): the user's personal ciphers, and organization ciphers by
// store.UserAccess.VisibleOrgCipher (the rule the event collector shares).
func (ua *userAccess) visible(c *model.Cipher, links []store.VaultCipherCollection) bool {
	if c.UserID != nil {
		return *c.UserID == ua.UserID
	}
	return c.OrgID != nil && ua.VisibleOrgCipher(*c.OrgID, links)
}

// visibleCollections are the collection ids the client is told the cipher
// is in (collectionIds) in the user's vault.
func (ua *userAccess) visibleCollections(c *model.Cipher, cols []colAccess, sc scope) []string {
	out := []string{}
	if c.OrgID == nil {
		return out
	}
	m := ua.Members[*c.OrgID]
	if m == nil {
		return out
	}
	orgWide := m.OrgWide() || isAdminType(m.Member.Type) ||
		(sc == scopeAdmin && canEditAny(m))
	for _, col := range cols {
		if col.User != nil || len(col.Groups) > 0 || (orgWide && !col.Default) {
			out = append(out, col.ID)
		}
	}
	return out
}

// writableCurrentCollections are the cipher's collections the user may
// change through the personal collections route (upstream get_collections):
// org-wide through access_all, or an own writable assignment, or else a
// writable group assignment. In the admin scope, owners, admins and members
// who may edit any collection may change every shared collection.
func (ua *userAccess) writableCurrentCollections(c *model.Cipher, cols []colAccess, sc scope) []string {
	out := []string{}
	if c.OrgID == nil {
		return out
	}
	m := ua.Members[*c.OrgID]
	if m == nil {
		return out
	}
	orgWide := m.OrgWide()
	if sc == scopeAdmin {
		orgWide = orgWide || canEditAny(m)
	}
	for _, col := range cols {
		ok := orgWide && !col.Default
		if col.User != nil {
			ok = ok || !col.User.ReadOnly
		} else {
			for _, g := range col.Groups {
				ok = ok || !g.ReadOnly
			}
		}
		if ok {
			out = append(out, col.ID)
		}
	}
	return out
}

// collectionWritable reports whether the user may put items into (or take
// them out of) collection col of organization orgID (store.MemberAccess.Writable).
func (ua *userAccess) collectionWritable(orgID string, col *model.Collection) bool {
	return col != nil && col.OrgID == orgID && ua.Members[orgID].Writable(col)
}

// collectionAssignable: col is not another member's My Items collection
// (store.MemberAccess.MayAssignInto).
func (ua *userAccess) collectionAssignable(orgID string, col *model.Collection) bool {
	m := ua.Members[orgID]
	return m != nil && m.MayAssignInto(col)
}

// collectionManageable: the user has the manage option on the collection
// (organization import). The owner of a My Items collection manages it.
func (ua *userAccess) collectionManageable(orgID string, col *model.Collection) bool {
	m := ua.Members[orgID]
	if m == nil || col == nil || col.OrgID != orgID {
		return false
	}
	if col.DefaultUserID != nil {
		return *col.DefaultUserID == ua.UserID
	}
	return m.ExplicitManage(col.ID)
}
