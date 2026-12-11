package orgs

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/api/identity"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

type publicOrgKey struct{}

// requireOrgAPIToken accepts an organization API access token (issued by the
// identity module for client_credentials with "organization.<id>") whose
// key row is still the organization's current one: rotating the key ends
// every token issued for the old one.
func (h *handler) requireOrgAPIToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		fail := func() { httpx.WriteError(w, r, h.d.Log, httpx.Unauthorized("Invalid token")) }
		tok := auth.BearerToken(r)
		if tok == "" {
			fail()
			return
		}
		c := &identity.OrgAPIKeyClaims{}
		if err := h.d.Auth.Verify(auth.KindOrgAPIKey, tok, c); err != nil {
			fail()
			return
		}
		orgID, ok := strings.CutPrefix(c.ClientID, "organization.")
		if !ok || orgID != c.ClientSub || !crypto.IsUUID(orgID) {
			fail()
			return
		}
		k, err := h.d.Store.GetOrgAPIKey(ctx, orgID)
		if err != nil || k.OrgID != orgID || k.ID != c.Subject {
			fail()
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, publicOrgKey{}, orgID)))
	})
}

type importReq struct {
	Groups []struct {
		Name              string   `json:"name"`
		ExternalID        string   `json:"externalId"`
		MemberExternalIDs []string `json:"memberExternalIds"`
	} `json:"groups"`
	Members []struct {
		Email      string `json:"email"`
		ExternalID string `json:"externalId"`
		Deleted    bool   `json:"deleted"`
	} `json:"members"`
	OverwriteExisting bool `json:"overwriteExisting"`
}

func validImport(req *importReq) error {
	if len(req.Members) > maxImportMembers || len(req.Groups) > maxImportGroups {
		return httpx.BadRequest("Too many members or groups.")
	}
	for _, m := range req.Members {
		if !accounts.ValidEmail(store.NormalizeEmail(m.Email)) || m.ExternalID == "" || len(m.ExternalID) > maxExternalIDLen {
			return httpx.BadRequest("Invalid member.")
		}
	}
	for _, g := range req.Groups {
		if strings.TrimSpace(g.Name) == "" || len([]rune(g.Name)) > 100 || g.ExternalID == "" ||
			len(g.ExternalID) > maxExternalIDLen || len(g.MemberExternalIDs) > maxImportMembers {
			return httpx.BadRequest("Invalid group.")
		}
	}
	return nil
}

// publicImport is the directory connector's sync. Owners are never revoked
// or removed by it; new members are invited as Users.
func (h *handler) publicImport(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	orgID, _ := ctx.Value(publicOrgKey{}).(string)
	var req importReq
	if err := httpx.DecodeJSON(w, r, max(h.d.Config.MaxJSONBody, 8<<20), &req); err != nil {
		return err
	}
	if err := validImport(&req); err != nil {
		return err
	}
	o, err := h.d.Store.GetOrganization(ctx, orgID)
	if err != nil {
		return httpx.Internal(err)
	}
	mail := h.d.Config.MailEnabled()
	for _, im := range req.Members {
		email := store.NormalizeEmail(im.Email)
		ext := im.ExternalID
		m, err := h.d.Store.GetMembershipByEmail(ctx, email, orgID)
		switch {
		case err == nil:
			// Each change is its own narrow write: the import is long, and a
			// member revoked or changed by an admin meanwhile must stay so.
			if m.ExternalID == nil || *m.ExternalID != ext {
				if err := h.d.Store.SetMembershipExternalID(ctx, m.ID, orgID, ext); err != nil {
					return httpx.Internal(err)
				}
			}
			if im.Deleted {
				if m.Type != model.MembershipOwner && m.Status != model.MembershipRevoked {
					ok, err := h.d.Store.RevokeMembership(ctx, m.ID, orgID, m.Status, m.Type)
					if err != nil {
						return httpx.Internal(err)
					}
					if ok {
						h.touch(ctx, m.UserID)
					}
				}
			} else if m.Type != model.MembershipOwner && m.Status == model.MembershipRevoked {
				st, err := h.d.Store.RestoredStatus(ctx, m.ID, orgID)
				if err != nil {
					return httpx.Internal(err)
				}
				m.Status = st
				if err := h.checkUserAllowed(ctx, h.d.Store, m, "restore"); err != nil {
					h.d.Log.Info("import: member not restored", "member", m.ID, "reason", clientMessage(err))
					continue
				}
				memberWriteHook("import-restore", m.ID)
				ok, err := h.d.Store.RestoreMembership(ctx, m.ID, orgID, m.Type, st)
				if err != nil {
					return httpx.Internal(err)
				}
				if !ok {
					h.d.Log.Info("import: member not restored", "member", m.ID, "reason", "changed concurrently")
					continue
				}
				h.touch(ctx, m.UserID)
			}
			continue
		case !errors.Is(err, store.ErrNotFound):
			return httpx.Internal(err)
		}
		if im.Deleted {
			continue
		}
		var u *model.User
		created := false
		nm := &model.Membership{ID: crypto.NewUUID(), OrgID: orgID, Type: model.MembershipUser,
			Status: model.MembershipInvited, ExternalID: &ext, InvitedByEmail: &o.BillingEmail}
		err = h.tx(ctx, func(tx *store.Store) error {
			var err error
			u, err = tx.GetUserByEmail(ctx, email)
			if errors.Is(err, store.ErrNotFound) {
				u = accounts.NewUser(h.d, email)
				if err := tx.CreateUser(ctx, u); err != nil {
					return err
				}
				created = true
				if !mail {
					if err := tx.AddInvitation(ctx, email); err != nil {
						return err
					}
				}
			} else if err != nil {
				return err
			}
			nm.UserID = u.ID
			if !mail && u.HasMasterPassword() {
				// Without mail an existing account is accepted at once, like
				// the interactive invite, so the same join checks apply (two-step
				// login, single organization). bitwarden/server's import always
				// invites and checks on accept; a member refused here is added as
				// Invited instead, and the check runs again when an admin
				// re-invites them.
				nm.Status = model.MembershipAccepted
				if err := h.checkUserAllowed(ctx, tx, nm, "join"); err != nil {
					var he *httpx.Error
					if !errors.As(err, &he) || he.Status >= 500 {
						return err
					}
					h.d.Log.Info("import: member added as invited", "member", nm.ID, "reason", clientMessage(err))
					nm.Status = model.MembershipInvited
				}
			}
			return tx.CreateMembership(ctx, nm)
		})
		if err != nil {
			return httpx.Internal(err)
		}
		if mail {
			if err := h.sendInvite(ctx, u, o, nm.ID, &o.BillingEmail); err != nil {
				if created {
					_ = h.d.Store.DeleteUser(ctx, u.ID)
				} else {
					_ = h.d.Store.DeleteMembership(ctx, nm.ID, orgID)
				}
				return httpx.BadRequest("Error sending invite").WithErr(err)
			}
		}
	}

	if h.cfg.groups {
		for _, ig := range req.Groups {
			ext := ig.ExternalID
			g, err := h.d.Store.GetGroupByExternalID(ctx, ext, orgID)
			now := h.d.Now()
			switch {
			case errors.Is(err, store.ErrNotFound):
				g = &model.Group{ID: crypto.NewUUID(), OrgID: orgID, Name: ig.Name, ExternalID: &ext,
					CreationDate: now, RevisionDate: now}
				if err := h.d.Store.CreateGroup(ctx, g); err != nil {
					return httpx.Internal(err)
				}
			case err != nil:
				return httpx.Internal(err)
			case g.Name != ig.Name:
				g.Name, g.RevisionDate = ig.Name, now
				if err := h.d.Store.UpdateGroup(ctx, g); err != nil {
					return httpx.Internal(err)
				}
			}
			err = h.tx(ctx, func(tx *store.Store) error {
				if err := tx.DeleteGroupMembers(ctx, g.ID); err != nil {
					return err
				}
				for _, me := range ig.MemberExternalIDs {
					m, err := tx.GetMembershipByExternalID(ctx, me, orgID)
					if errors.Is(err, store.ErrNotFound) {
						continue
					} else if err != nil {
						return err
					}
					if err := tx.AddGroupMember(ctx, g.ID, m.ID); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				return httpx.Internal(err)
			}
		}
	}

	if req.OverwriteExisting {
		keep := map[string]bool{}
		for _, im := range req.Members {
			keep[im.ExternalID] = true
		}
		ms, err := h.d.Store.ListOrgMemberships(ctx, orgID)
		if err != nil {
			return httpx.Internal(err)
		}
		for _, m := range ms {
			if m.ExternalID == nil || keep[*m.ExternalID] || m.Type == model.MembershipOwner {
				continue
			}
			ok, err := h.d.Store.DeleteMembershipFrom(ctx, m.ID, orgID, m.Status, m.Type)
			if err != nil {
				return httpx.Internal(err)
			}
			if ok {
				h.touch(ctx, m.UserID)
			}
		}
	}
	h.touchOrg(ctx, orgID)
	return httpx.NoContent(w)
}
