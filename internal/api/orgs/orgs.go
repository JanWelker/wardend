// Package orgs implements organizations, memberships, collections, groups,
// policies, events and org API keys (vaultwarden organizations.rs,
// events.rs, public.rs). It installs Hooks.SetProfileOrgs,
// Hooks.SetPolicies, Hooks.SetEvents, the "collections" and "policies" sync
// sections and an OnBeforeUserDelete hook (refusing to delete an organization's last owner).
//
// Authorization lives in roles.go: every /api/organizations/{orgId}/...
// route is wrapped in a guard that loads the caller's membership of exactly
// that organization; handlers then only look objects up scoped to that
// organization id.
//
// Module configuration (WARDEND_*):
//
//	WARDEND_ORG_EVENTS_ENABLED   record the organization event log (default true; upstream default false)
//	WARDEND_EVENTS_DAYS_RETAIN   delete events older than this many days, 0 = keep (default 365)
//	WARDEND_ORG_GROUPS_ENABLED   groups (default true; upstream default false)
//	WARDEND_ORG_CUSTOM_ROLES     the Custom role with granular permissions (default false, as upstream)
package orgs

import (
	"context"
	"net/http"
	"net/netip"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/store"
)

type modConfig struct {
	events      bool
	eventsDays  int
	groups      bool
	customRoles bool
	// invitesPerHour caps the invitation mails one user can trigger
	// (invite and reinvite); 0 disables the limit.
	invitesPerHour int
}

func readConfig(c *config.Config) (modConfig, error) {
	r := config.NewReader(c.Lookup)
	mc := modConfig{
		events:      r.Bool("WARDEND_ORG_EVENTS_ENABLED", true),
		eventsDays:  r.Int("WARDEND_EVENTS_DAYS_RETAIN", 365, 0, 100*365),
		groups:      r.Bool("WARDEND_ORG_GROUPS_ENABLED", true),
		customRoles: r.Bool("WARDEND_ORG_CUSTOM_ROLES", false),
		// Shared name with the emergency module; each module keeps its own budget.
		invitesPerHour: r.Int("WARDEND_INVITE_RATE_LIMIT_PER_HOUR", 20, 0, 100_000),
	}
	return mc, r.Err()
}

type handler struct {
	d   *app.Deps
	cfg modConfig
	// invites limits invitation mails per inviting user (nil: unlimited).
	invites *httpx.Limiter
}

// allowInvites takes n tokens from the calling user's invitation budget.
// Invitations send mail to arbitrary addresses, so without a cap one account
// could use the server to flood an inbox (reinvite) or spam many addresses.
func (h *handler) allowInvites(r *http.Request, n int) error {
	if h.invites == nil {
		return nil
	}
	key := auth.User(r.Context()).ID
	for range n {
		if !h.invites.Allow(key) {
			return httpx.TooManyRequests()
		}
	}
	return nil
}

// Limits on request contents.
const (
	maxNameLen       = 1000 // encrypted collection/organization names are EncStrings; plain org name is short
	maxOrgNameLen    = 50
	maxBulkIDs       = 500
	maxInviteEmails  = 20
	maxExternalIDLen = 300
	maxImportMembers = 10_000
	maxImportGroups  = 2_000
)

// Register adds the orgs routes and installs its hooks.
func Register(r *httpx.Router, d *app.Deps) error {
	mc, err := readConfig(d.Config)
	if err != nil {
		return err
	}
	h := &handler{d: d, cfg: mc}
	if mc.invitesPerHour > 0 {
		h.invites = httpx.NewLimiter(float64(mc.invitesPerHour)/60, mc.invitesPerHour, 0, d.Now)
	}

	a := r.With(d.RequireAuth())
	unauth := r.With(httpx.RateLimitIP(d.Limits.Unauth))
	g := func(c check) *httpx.Router { return a.With(h.guard(c)) }
	member, confirmedM := g(isMember), g(isConfirmed)
	owner, admin, loose := g(isOwner), g(isAdmin), g(h.managerLoose)
	users, groups, policies := g(h.withPerm(permManageUsers)), g(h.withPerm(permManageGroups)), g(h.withPerm(permManagePolicies))
	recovery, eventLogs := g(h.withPerm(permManageResetPassword)), g(h.withPerm(permAccessEventLogs))

	const o = "/api/organizations/{orgId}"

	// Organizations
	a.Handle("POST /api/organizations", h.createOrg)
	owner.Handle("GET "+o, h.getOrg)
	owner.Handle("PUT "+o, h.putOrg)
	owner.Handle("POST "+o, h.putOrg)
	owner.Handle("DELETE "+o, h.deleteOrg)
	owner.Handle("POST "+o+"/delete", h.deleteOrg)
	// Any member may leave, Invited, Accepted and Revoked ones included
	// (declining, or ending a revoked membership); upstream lets only
	// confirmed members leave.
	a.With(h.guardRevoked(isMember, true)).Handle("POST "+o+"/leave", h.leaveOrg)
	member.Handle("GET "+o+"/public-key", h.getPublicKey)
	member.Handle("GET "+o+"/keys", h.getPublicKey)
	recovery.Handle("POST "+o+"/keys", h.postOrgKeys)
	users.Handle("GET "+o+"/private-key", h.getPrivateKey)
	admin.Handle("POST "+o+"/keys/organization-key-id", h.postOrgKeyID)
	owner.Handle("POST "+o+"/api-key", h.apiKey)
	owner.Handle("POST "+o+"/rotate-api-key", h.apiKey)
	member.Handle("GET "+o+"/auto-enroll-status", h.autoEnrollStatus)
	member.Handle("GET "+o+"/billing/vnext/warnings", h.billingWarnings)
	member.Handle("GET "+o+"/billing/vnext/self-host/metadata", h.selfHostMetadata)
	a.Handle("GET /api/plans", h.plans)
	// The clients ask before login, without a token; that matters only with
	// SSO (the answer is the same for every email). Without SSO it stays
	// behind authentication like the rest.
	if d.Config.SSO.Enabled {
		unauth.Handle("POST /api/organizations/domain/sso/verified", h.ssoVerified)
	} else {
		a.Handle("POST /api/organizations/domain/sso/verified", h.ssoVerified)
	}
	a.Handle("GET /api/collections", h.myCollections)

	// Members
	loose.Handle("GET "+o+"/users", h.listMembers)
	loose.Handle("GET "+o+"/users/mini-details", h.miniDetails)
	users.Handle("GET "+o+"/users/{memberId}", h.getMember)
	users.Handle("POST "+o+"/users/invite", h.invite)
	users.Handle("POST "+o+"/users/reinvite", h.bulkReinvite)
	users.Handle("POST "+o+"/users/{memberId}/reinvite", h.reinvite)
	users.Handle("GET "+o+"/users/{memberId}/invite-link", h.inviteLink)
	a.Handle("POST "+o+"/users/{memberId}/accept", h.accept)
	users.Handle("POST "+o+"/users/confirm", h.bulkConfirm)
	users.Handle("POST "+o+"/users/{memberId}/confirm", h.confirm)
	users.Handle("PUT "+o+"/users/{memberId}", h.editMember)
	users.Handle("POST "+o+"/users/{memberId}", h.editMember)
	users.Handle("DELETE "+o+"/users", h.bulkDeleteMembers)
	users.Handle("POST "+o+"/users/remove", h.bulkDeleteMembers)
	users.Handle("DELETE "+o+"/users/{memberId}", h.deleteMember)
	users.Handle("POST "+o+"/users/{memberId}/remove", h.deleteMember)
	users.Handle("POST "+o+"/users/public-keys", h.publicKeys)
	for _, m := range []string{"PUT", "PATCH"} {
		users.Handle(m+" "+o+"/users/revoke", h.bulkRevoke)
		users.Handle(m+" "+o+"/users/{memberId}/revoke", h.revoke)
		users.Handle(m+" "+o+"/users/restore", h.bulkRestore)
		users.Handle(m+" "+o+"/users/{memberId}/restore", h.restore)
	}
	users.Handle("PUT "+o+"/users/{memberId}/restore/vnext", h.restore)
	// A member declining the data ownership policy's migration revokes
	// themselves; any confirmed member may call it, eligibility is checked inside.
	confirmedM.Handle("PUT "+o+"/users/revoke-self", h.revokeSelf)
	member.Handle("PUT "+o+"/users/{userId}/reset-password-enrollment", h.resetPasswordEnrollment)
	recovery.Handle("GET "+o+"/users/{memberId}/reset-password-details", h.resetPasswordDetails)
	recovery.Handle("PUT "+o+"/users/{memberId}/reset-password", h.adminResetPassword)
	recovery.Handle("PUT "+o+"/users/{memberId}/recover-account", h.adminResetPassword)

	// Collections
	loose.Handle("GET "+o+"/collections", h.listCollections)
	loose.Handle("GET "+o+"/collections/details", h.listCollectionDetails)
	loose.Handle("POST "+o+"/collections", h.createCollection)
	loose.Handle("POST "+o+"/collections/bulk-access", h.bulkAccess)
	loose.Handle("DELETE "+o+"/collections", h.bulkDeleteCollections)
	loose.Handle("POST "+o+"/collections/delete", h.bulkDeleteCollections)
	readCol := g(h.onCollection(colRead))
	readCol.Handle("GET "+o+"/collections/{colId}", h.getCollection)
	readCol.Handle("GET "+o+"/collections/{colId}/details", h.getCollectionDetails)
	g(h.onCollection(colReadAccess)).Handle("GET "+o+"/collections/{colId}/users", h.getCollectionUsers)
	editCol := g(h.onCollection(colEdit))
	editCol.Handle("PUT "+o+"/collections/{colId}", h.updateCollection)
	editCol.Handle("POST "+o+"/collections/{colId}", h.updateCollection)
	delCol := g(h.onCollection(colDelete))
	delCol.Handle("DELETE "+o+"/collections/{colId}", h.deleteCollection)
	delCol.Handle("POST "+o+"/collections/{colId}/delete", h.deleteCollection)

	// Groups
	loose.Handle("GET "+o+"/groups", h.listGroups)
	loose.Handle("GET "+o+"/groups/details", h.listGroupDetails)
	groups.Handle("POST "+o+"/groups", h.createGroup)
	groups.Handle("GET "+o+"/groups/{groupId}", h.getGroup)
	groups.Handle("GET "+o+"/groups/{groupId}/details", h.getGroupDetails)
	groups.Handle("PUT "+o+"/groups/{groupId}", h.updateGroup)
	groups.Handle("POST "+o+"/groups/{groupId}", h.updateGroup)
	groups.Handle("DELETE "+o+"/groups/{groupId}", h.deleteGroup)
	groups.Handle("POST "+o+"/groups/{groupId}/delete", h.deleteGroup)
	groups.Handle("DELETE "+o+"/groups", h.bulkDeleteGroups)
	groups.Handle("POST "+o+"/groups/delete", h.bulkDeleteGroups)
	groups.Handle("GET "+o+"/groups/{groupId}/users", h.getGroupUsers)

	// Policies
	policies.Handle("GET "+o+"/policies", h.listPolicies)
	unauth.Handle("GET "+o+"/policies/token", h.policiesByToken)
	member.Handle("GET "+o+"/policies/master-password", h.masterPasswordPolicy)
	policies.Handle("GET "+o+"/policies/{type}", h.getPolicy)
	policies.Handle("PUT "+o+"/policies/{type}", h.putPolicy)
	policies.Handle("PUT "+o+"/policies/{type}/vnext", h.putPolicy)

	// Events
	eventLogs.Handle("GET "+o+"/events", h.orgEvents)
	eventLogs.Handle("GET "+o+"/users/{memberId}/events", h.memberEvents)
	a.Handle("GET /api/ciphers/{cipherId}/events", h.cipherEvents)
	a.Handle("POST /events/collect", h.collectEvents)
	a.Handle("POST /api/collect", h.collectEvents)

	// Public API (organization API key)
	r.With(httpx.RateLimitIP(d.Limits.Unauth), h.requireOrgAPIToken).
		Handle("POST /api/public/organization/import", h.publicImport)

	// Collection access is decided in the store for every module (vault
	// included); it follows this module's groups / custom roles switches.
	d.Store.SetAccessOptions(store.AccessOptions{Groups: mc.groups, CustomRoles: mc.customRoles})

	// Hooks
	d.Hooks.SetProfileOrgs(profileOrgs{h})
	d.Hooks.SetPolicies(policyHook{h})
	d.Hooks.SetEvents(eventLogger{h})
	d.Hooks.RegisterSyncSection("collections", func(ctx context.Context, userID string) (any, error) {
		return h.userCollections(ctx, userID)
	})
	d.Hooks.RegisterSyncSection("policies", h.syncPolicies)
	d.Hooks.OnBeforeUserDelete(h.beforeUserDelete)
	if mc.eventsDays > 0 {
		d.Jobs.Every("orgs-event-retention", 6*time.Hour, h.purgeOldEvents)
	}
	return nil
}

func (h *handler) decode(w http.ResponseWriter, r *http.Request, v any) error {
	return httpx.DecodeJSON(w, r, h.d.Config.MaxJSONBody, v)
}

// list wraps data in the Bitwarden list shape.
func list(data any) map[string]any {
	return map[string]any{"data": data, "object": "list", "continuationToken": nil}
}

// logEvent records an organization event done by the caller of r.
func (h *handler) logEvent(r *http.Request, e app.Event) {
	h.d.Hooks.Events().Log(r.Context(), requestEvent(r, e))
}

// requestEvent fills the organization, acting user, device type and IP of e
// from the request.
func requestEvent(r *http.Request, e app.Event) app.Event {
	oc, _ := r.Context().Value(ctxKey{}).(*orgCtx)
	if oc != nil {
		if e.OrgID == "" {
			e.OrgID = oc.OrgID
		}
		if e.ActingUserID == "" {
			e.ActingUserID = oc.User.ID
		}
		if oc.Device != nil {
			e.DeviceType = oc.Device.Type
		}
	}
	if ip, ok := httpx.ClientIP(r.Context()); ok {
		e.IP = ip
	} else {
		e.IP = netip.Addr{}
	}
	return e
}

// actingDevice returns the id of the device behind an org request ("" for none).
func actingDevice(r *http.Request) string {
	if oc, _ := r.Context().Value(ctxKey{}).(*orgCtx); oc != nil && oc.Device != nil {
		return oc.Device.ID
	}
	return ""
}

// touch bumps the revision date of users so clients sync.
func (h *handler) touch(ctx context.Context, userIDs ...string) {
	if err := h.d.Store.TouchUsers(ctx, userIDs, h.d.Now()); err != nil {
		h.d.Log.Error("touch users", "err", err)
	}
}

// touchOrg bumps the revision date of every member of the organization.
func (h *handler) touchOrg(ctx context.Context, orgID string) {
	ids, err := h.d.Store.OrgMemberUserIDs(ctx, orgID)
	if err != nil {
		h.d.Log.Error("list org members", "err", err)
		return
	}
	h.touch(ctx, ids...)
}

// notifyOrgKeys tells a user's clients to sync their organization keys.
func (h *handler) notifyOrgKeys(r *http.Request, userID string) {
	h.d.Notifier.UserUpdate(r.Context(), app.SyncOrgKeys, userID, h.d.Now(), actingDevice(r))
}

// tx runs fn in a store transaction.
func (h *handler) tx(ctx context.Context, fn func(tx *store.Store) error) error {
	return h.d.Store.Tx(ctx, fn)
}
