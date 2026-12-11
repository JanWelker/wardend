package orgs

import (
	"context"
	"errors"
	"sort"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Collection access of a member.
//
// Which collections a member reaches and with which flags is decided by
// store.MemberAccess (internal/store/cipher_access.go), the implementation
// the vault module uses for cipher access too: a member reaches a
// collection through access to all collections (role Owner/Admin or the
// access_all flag), a group with access to all collections, a direct
// assignment (users_collections) or a group assignment (collections_groups);
// only confirmed memberships count. This file adds the admin console rules
// (which collections a member may edit, delete or read the access of).

// access is one collection access as the orgs JSON shows it (store.AccessFlags).
type access struct {
	ReadOnly, HidePasswords, Manage bool
}

func (h *handler) loadMemberAccess(ctx context.Context, m *model.Membership) (*store.MemberAccess, error) {
	return h.d.Store.LoadMemberAccess(ctx, m)
}

// managedByRole: for Managers and above, whether the member manages the
// collection: Owners and Admins all (the organization setting "allow admin
// access to all collection items" is always on here), a Manager with access
// to all collections (own flag or group) all, otherwise only those with the
// manage option (store.MemberAccess.ExplicitManage).
//
// Full read/write access ("can edit") is not the manage option. Treating it
// as such let a Manager rename or delete a collection and rewrite its access
// lists with nothing but "can edit" on it; vaultwarden fixed the same as
// GHSA-h4hq-rgvh-wh27, and bitwarden/server (which turned Managers into Users
// with the manage option on their collections) requires the manage option.
func managedByRole(m *model.Membership, ma *store.MemberAccess, colID string) bool {
	if atLeast(m, model.MembershipAdmin) || m.AccessAll || ma.GroupFull {
		return true
	}
	return ma.ExplicitManage(colID)
}

// memberMay reports whether the confirmed member m may do a with the
// collection colID of m's organization.
func (h *handler) memberMay(ctx context.Context, a colAction, m *model.Membership, colID string) (bool, error) {
	if !confirmed(m) {
		return false, nil
	}
	if _, err := h.d.Store.GetCollection(ctx, colID, m.OrgID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	ma, err := h.loadMemberAccess(ctx, m)
	if err != nil {
		return false, err
	}
	if rank(m.Type) >= rank(model.MembershipManager) {
		if a == colDelete && !atLeast(m, model.MembershipAdmin) && !m.AccessAll {
			// The clients are told collection deletion is limited to Owners,
			// Admins and Delete any collection (limitCollectionDeletion), as
			// in bitwarden/server the manage option alone does not allow it.
			// A Manager with the access_all flag is shown that permission.
			return false, nil
		}
		return managedByRole(m, ma, colID), nil
	}
	// A User's access to all collections only extends their own vault; it
	// never grants anything in the admin console.
	if fullAccess(m) {
		return false, nil
	}
	switch a {
	case colDelete:
		// Collection deletion is limited: the manage option is not enough.
		return h.hasPerm(m, permDeleteAnyCollection), nil
	case colEdit:
		return h.hasPerm(m, permEditAnyCollection) || ma.ExplicitManage(colID), nil
	case colRead:
		return h.hasPerm(m, permEditAnyCollection) || h.hasPerm(m, permDeleteAnyCollection) ||
			h.hasPerm(m, permManageUsers) || ma.ExplicitManage(colID), nil
	default: // colReadAccess
		return h.hasPerm(m, permEditAnyCollection) || h.hasPerm(m, permDeleteAnyCollection) ||
			ma.ExplicitManage(colID), nil
	}
}

// managesAnyCollection: a member below Manager who has the manage option on
// some shared collection.
func (h *handler) managesAnyCollection(ctx context.Context, m *model.Membership) (bool, error) {
	if !confirmed(m) || fullAccess(m) {
		return false, nil
	}
	ma, err := h.loadMemberAccess(ctx, m)
	if err != nil {
		return false, err
	}
	return ma.AnyExplicitManage(), nil
}

// userCollections returns every collection the user sees in their own
// vault, with access, over all confirmed memberships (store.MemberAccess.Details).
func (h *handler) userCollections(ctx context.Context, userID string) ([]map[string]any, error) {
	ua, err := h.d.Store.LoadUserAccess(ctx, userID)
	if err != nil {
		return nil, err
	}
	orgIDs := make([]string, 0, len(ua.Members))
	for id := range ua.Members {
		orgIDs = append(orgIDs, id)
	}
	sort.Strings(orgIDs)
	out := []map[string]any{}
	for _, orgID := range orgIDs {
		ma := ua.Members[orgID]
		cols, err := h.d.Store.ListOrgCollections(ctx, orgID)
		if err != nil {
			return nil, err
		}
		for _, c := range cols {
			if a, ok := ma.Details(c); ok {
				out = append(out, collectionDetailsJSON(c, access(a)))
			}
		}
	}
	return out, nil
}
