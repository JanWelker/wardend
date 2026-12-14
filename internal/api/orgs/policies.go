package orgs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

const (
	policyTwoFactor     = int(app.PolicyTwoFactorAuthentication)
	policyMasterPwd     = int(app.PolicyMasterPassword)
	policySingleOrg     = int(app.PolicySingleOrg)
	policyResetPassword = int(app.PolicyResetPassword)
	maxPolicyType       = 23
)

// supportedPolicy: the policy types that can be stored. Require SSO (4),
// automatic confirmation (18) and blocking claimed domains (19) depend on
// features this server does not have.
func supportedPolicy(t int) bool {
	return t >= 0 && t <= maxPolicyType && t != 4 && t != 18 && t != 19
}

// adminExempt: Owners and Admins are exempt from most policies, as upstream.
// The master password, password generator and account recovery policies
// apply to everyone.
func adminExempt(t int) bool {
	switch app.PolicyType(t) {
	case app.PolicyMasterPassword, app.PolicyPasswordGenerator, app.PolicyResetPassword:
		return false
	}
	return true
}

// Policy types the dependency table names that app does not declare.
const (
	policyMaximumVaultTimeout = int(app.PolicyMaximumVaultTimeout)
	policyURIMatchDefaults    = 16
	policyVaultBanner         = 20 // upstream OrganizationUserNotification
	policyFillAssist          = 22
)

// policyRequires is upstream's policy dependency table (the
// IEnforceDependentPoliciesEvent handlers): a policy can only be turned on
// while the policies it lists are on, and a policy can only be turned off
// while no policy that lists it is on. Only types this server stores appear;
// Require SSO (4) and automatic user confirmation (18), which upstream also
// ties to Single organization, are unsupported here.
var policyRequires = map[int][]int{
	policyResetPassword:       {policySingleOrg},
	policyMaximumVaultTimeout: {policySingleOrg},
	policyURIMatchDefaults:    {policySingleOrg},
	policyVaultBanner:         {policySingleOrg},
	policyFillAssist:          {policySingleOrg},
}

// policyNames are the display names upstream puts in the dependency errors
// (PolicyTypeExtensions.GetName, without the VFO1 terminology).
var policyNames = map[int]string{
	policyTwoFactor:                           "Require two-step login",
	policyMasterPwd:                           "Master password requirements",
	int(app.PolicyPasswordGenerator):          "Password generator",
	policySingleOrg:                           "Single organization",
	int(app.PolicyPersonalOwnership):          "Centralize organization ownership",
	int(app.PolicyDisableSend):                "Remove Send",
	int(app.PolicySendOptions):                "Send options",
	policyResetPassword:                       "Account recovery administration",
	policyMaximumVaultTimeout:                 "Session timeout",
	int(app.PolicyDisablePersonalVaultExport): "Remove export",
	int(app.PolicyActivateAutofill):           "Enable autofill on page load",
	int(app.PolicyAutomaticAppLogIn):          "Automatic login with SSO",
	int(app.PolicyFreeFamiliesSponsorship):    "Remove sponsored Families plan",
	int(app.PolicyRemoveUnlockWithPin):        "Remove Unlock with PIN",
	int(app.PolicyRestrictedItemTypes):        "Remove card item type",
	policyURIMatchDefaults:                    "Default URI match detection",
	policyVaultBanner:                         "Vault banner",
	policyFillAssist:                          "Activate fill assist",
}

func policyName(t int) string {
	if n, ok := policyNames[t]; ok {
		return n
	}
	return "policy " + strconv.Itoa(t)
}

// checkPolicyDependencies refuses a change of policy t (turning it on or off)
// that would leave a policy on without one it requires, with upstream's
// messages. Only the transition is checked, never the steady state, so an
// organization that already holds an inconsistent combination (for example
// Account recovery without Single organization, which older versions of this
// server allowed) keeps working: it can still edit the data of its policies,
// turn the dependent policy off or the required one on; it just cannot make
// the inconsistency deeper or create a new one. Nothing is repaired at startup.
func checkPolicyDependencies(ctx context.Context, st *store.Store, orgID string, t int, wasEnabled, enable bool) error {
	enabled := func(pt int) (bool, error) {
		p, err := st.GetPolicy(ctx, orgID, pt)
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return err == nil && p.Enabled, err
	}
	switch {
	case enable && !wasEnabled:
		for _, req := range policyRequires[t] {
			on, err := enabled(req)
			if err != nil {
				return httpx.Internal(err)
			}
			if !on {
				return httpx.BadRequest(fmt.Sprintf("Turn on the %s policy because it is required for the %s policy.",
					policyName(req), policyName(t)))
			}
		}
	case !enable && wasEnabled:
		var on []int
		for dep, reqs := range policyRequires {
			if !slices.Contains(reqs, t) {
				continue
			}
			ok, err := enabled(dep)
			if err != nil {
				return httpx.Internal(err)
			}
			if ok {
				on = append(on, dep)
			}
		}
		slices.Sort(on)
		switch len(on) {
		case 0:
		case 1:
			return httpx.BadRequest(fmt.Sprintf("Turn off the %s policy because it requires the %s policy.",
				policyName(on[0]), policyName(t)))
		default:
			return httpx.BadRequest(fmt.Sprintf("Turn off all of the policies that require the %s policy.", policyName(t)))
		}
	}
	return nil
}

func (h *handler) policyType(r *http.Request) (int, error) {
	t, err := strconv.Atoi(r.PathValue("type"))
	if err != nil || !supportedPolicy(t) {
		return 0, httpx.BadRequest("Invalid or unsupported policy type")
	}
	return t, nil
}

func (h *handler) listPolicies(w http.ResponseWriter, r *http.Request) error {
	ps, err := h.d.Store.ListOrgPolicies(r.Context(), org(r).OrgID)
	if err != nil {
		return httpx.Internal(err)
	}
	out := []any{}
	for _, p := range ps {
		out = append(out, policyJSON(p))
	}
	return httpx.JSON(w, list(out))
}

// orgPolicy returns the stored policy or a disabled default.
func (h *handler) orgPolicy(ctx context.Context, orgID string, t int) (*model.OrgPolicy, error) {
	p, err := h.d.Store.GetPolicy(ctx, orgID, t)
	if errors.Is(err, store.ErrNotFound) {
		return &model.OrgPolicy{ID: crypto.NewUUID(), OrgID: orgID, Type: t, Data: "null", RevisionDate: h.d.Now()}, nil
	}
	return p, err
}

func (h *handler) getPolicy(w http.ResponseWriter, r *http.Request) error {
	t, err := h.policyType(r)
	if err != nil {
		return err
	}
	p, err := h.orgPolicy(r.Context(), org(r).OrgID, t)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, policyJSON(p))
}

func (h *handler) masterPasswordPolicy(w http.ResponseWriter, r *http.Request) error {
	p, err := h.orgPolicy(r.Context(), org(r).OrgID, policyMasterPwd)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, policyJSON(p))
}

// policiesByToken lets an invited user see the policies before joining.
func (h *handler) policiesByToken(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	c := &auth.InviteClaims{}
	if err := h.d.Auth.Verify(auth.KindInvite, r.URL.Query().Get("token"), c); err != nil {
		return httpx.BadRequest("Invalid invitation token.").WithErr(err)
	}
	orgID := r.PathValue("orgId")
	if c.OrgID != orgID {
		return httpx.BadRequest("Token doesn't match request organization")
	}
	if orgID == app.AdminInviteID {
		return httpx.JSON(w, list([]any{}))
	}
	if !crypto.IsUUID(orgID) || !crypto.IsUUID(c.MemberID) {
		return errNoOrg
	}
	m, err := h.d.Store.GetMembership(ctx, c.MemberID, orgID)
	if err != nil || m.UserID != c.Subject || m.Status != model.MembershipInvited {
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return httpx.Internal(err)
		}
		return errNoOrg
	}
	ps, err := h.d.Store.ListOrgPolicies(ctx, orgID)
	if err != nil {
		return httpx.Internal(err)
	}
	out := []any{}
	for _, p := range ps {
		if p.Enabled {
			out = append(out, policyJSON(p))
		}
	}
	return httpx.JSON(w, list(out))
}

type policyBody struct {
	Enabled bool            `json:"enabled"`
	Data    json.RawMessage `json:"data"`
}

// validatePolicyData checks the data of the policy types the server reads.
func validatePolicyData(t int, data json.RawMessage) error {
	if len(bytes.TrimSpace(data)) == 0 || string(bytes.TrimSpace(data)) == "null" {
		return nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return httpx.BadRequest("Invalid policy data")
	}
	switch t {
	case policyMasterPwd:
		var d struct {
			MinComplexity *int  `json:"minComplexity"`
			MinLength     *int  `json:"minLength"`
			RequireLower  *bool `json:"requireLower"`
			RequireUpper  *bool `json:"requireUpper"`
			RequireNums   *bool `json:"requireNumbers"`
			RequireSpec   *bool `json:"requireSpecial"`
			EnforceLogin  *bool `json:"enforceOnLogin"`
		}
		if err := json.Unmarshal(data, &d); err != nil {
			return httpx.BadRequest("Invalid data for MasterPassword policy.")
		}
		if d.MinComplexity != nil && (*d.MinComplexity < 0 || *d.MinComplexity > 4) {
			return httpx.BadRequest("The field MinComplexity must be between 0 and 4.")
		}
		if d.MinLength != nil && (*d.MinLength < 12 || *d.MinLength > 128) {
			return httpx.BadRequest("The field MinLength must be between 12 and 128.")
		}
	case policyResetPassword:
		var d struct {
			AutoEnrollEnabled *bool `json:"autoEnrollEnabled"`
		}
		if err := json.Unmarshal(data, &d); err != nil {
			return httpx.BadRequest("Invalid data for ResetPassword policy.")
		}
	case int(app.PolicySendOptions):
		var d struct {
			DisableHideEmail *bool `json:"disableHideEmail"`
		}
		if err := json.Unmarshal(data, &d); err != nil {
			return httpx.BadRequest("Invalid data for SendOptions policy.")
		}
	}
	return nil
}

func (h *handler) putPolicy(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	t, err := h.policyType(r)
	if err != nil {
		return err
	}
	// Older clients send {enabled, data}, newer ones {policy: {...}, metadata}.
	var req struct {
		policyBody
		Policy *policyBody `json:"policy"`
		// Sent with the data ownership policy: the encrypted name for the
		// My Items collection of every member it applies to.
		Metadata *struct {
			DefaultUserCollectionName string `json:"defaultUserCollectionName"`
		} `json:"metadata"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	body := req.policyBody
	if req.Policy != nil {
		body = *req.Policy
	}
	if err := validatePolicyData(t, body.Data); err != nil {
		return err
	}
	colName := ""
	if req.Metadata != nil {
		colName = req.Metadata.DefaultUserCollectionName
	}
	if err := checkDefaultCollectionName(colName); err != nil {
		return err
	}
	orgID := org(r).OrgID
	p, err := h.orgPolicy(ctx, orgID, t)
	if err != nil {
		return httpx.Internal(err)
	}
	if err := checkPolicyDependencies(ctx, h.d.Store, orgID, t, p.Enabled, body.Enabled); err != nil {
		return err
	}
	data := "null"
	if d := bytes.TrimSpace(body.Data); len(d) > 0 {
		var compact bytes.Buffer
		if err := json.Compact(&compact, d); err != nil {
			return httpx.BadRequest("Invalid policy data")
		}
		data = compact.String()
	}
	p.Enabled, p.Data, p.RevisionDate = body.Enabled, data, h.d.Now()
	// Checked again next to the write: the transaction serialises two
	// requests that would each pass the check above (turning Account
	// recovery on while Single organization goes off).
	newlyEnabled := false
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		cur, err := tx.GetPolicy(ctx, orgID, t)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return httpx.Internal(err)
		}
		wasEnabled := cur != nil && cur.Enabled
		if err := checkPolicyDependencies(ctx, tx, orgID, t, wasEnabled, body.Enabled); err != nil {
			return err
		}
		if f := beforePolicySave.Load(); f != nil {
			if err := (*f)(); err != nil {
				return err
			}
		}
		if err := tx.UpsertPolicy(ctx, p); err != nil {
			return httpx.Internal(err)
		}
		newlyEnabled = body.Enabled && !wasEnabled
		if newlyEnabled && t == int(app.PolicyPersonalOwnership) && colName != "" {
			// Members confirmed before the policy was turned on get their
			// My Items collection with it; later ones at their confirmation.
			ms, err := tx.ListOrgMemberships(ctx, orgID)
			if err != nil {
				return httpx.Internal(err)
			}
			var uids []string
			for _, m := range ms {
				if m.Status == model.MembershipConfirmed {
					uids = append(uids, m.UserID)
				}
			}
			if _, err := tx.CreateDefaultCollections(ctx, orgID, colName, uids); err != nil {
				return httpx.Internal(err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Members are revoked (and mailed) only once the policy is saved: a
	// save that fails must not leave members removed for a policy that is
	// not on. Upstream enforces before saving. An error part way (a failed
	// read; revocations log their own failures) leaves the policy on and is
	// reported; turning the policy off and on again repeats the enforcement,
	// and the two-step login policy is enforced at login as well.
	if newlyEnabled {
		switch t {
		case policyTwoFactor:
			if err := h.enforceTwoFactor(r); err != nil {
				return err
			}
		case policySingleOrg:
			if err := h.enforceSingleOrg(r); err != nil {
				return err
			}
		}
	}
	h.logEvent(r, app.Event{Type: evPolicyUpdated, PolicyID: p.ID})
	h.touchOrg(ctx, orgID)
	return httpx.JSON(w, policyJSON(p))
}

// enforceTwoFactor revokes the members the newly enabled two-step login
// policy applies to who have no second factor (not the acting user, not
// Owners/Admins, not invited or already revoked members).
func (h *handler) enforceTwoFactor(r *http.Request) error {
	ctx := r.Context()
	oc := org(r)
	ms, err := h.d.Store.ListOrgMemberships(ctx, oc.OrgID)
	if err != nil {
		return httpx.Internal(err)
	}
	for _, m := range ms {
		if !adminExempt(policyTwoFactor) || rank(m.Type) >= rank(model.MembershipAdmin) || m.UserID == oc.User.ID ||
			(m.Status != model.MembershipAccepted && m.Status != model.MembershipConfirmed) {
			continue
		}
		on, err := h.d.Hooks.TwoFactor().Enabled(ctx, m.UserID)
		if err != nil {
			return httpx.Internal(err)
		}
		if on {
			continue
		}
		h.revokeForPolicy(ctx, m, requestEvent(r, app.Event{Type: evOrgUserRevoked2FANonCompliance}), actingDevice(r),
			h.d.Mailer.SendTwoFactorRemovedFromOrg)
	}
	return nil
}

// enforceSingleOrg revokes the members who are also members elsewhere.
func (h *handler) enforceSingleOrg(r *http.Request) error {
	ctx := r.Context()
	oc := org(r)
	ms, err := h.d.Store.ListOrgMemberships(ctx, oc.OrgID)
	if err != nil {
		return httpx.Internal(err)
	}
	for _, m := range ms {
		if rank(m.Type) >= rank(model.MembershipAdmin) || m.UserID == oc.User.ID ||
			(m.Status != model.MembershipAccepted && m.Status != model.MembershipConfirmed) {
			continue
		}
		n, err := h.d.Store.CountOtherMemberships(ctx, m.UserID, oc.OrgID, true)
		if err != nil {
			return httpx.Internal(err)
		}
		if n == 0 {
			continue
		}
		h.revokeForPolicy(ctx, m, requestEvent(r, app.Event{Type: evOrgUserRevokedSingleOrg}), actingDevice(r),
			h.d.Mailer.SendSingleOrgRemovedFromOrg)
	}
	return nil
}

// revokeForPolicy revokes m because a policy no longer allows it, logs ev
// (its type, actor, device and IP) for the membership, tells the user's
// clients to sync org keys and mails the user.
func (h *handler) revokeForPolicy(ctx context.Context, m *model.Membership, ev app.Event, actingDeviceID string,
	mail func(ctx context.Context, to, orgName string) error) {
	ok, err := h.d.Store.RevokeMembership(ctx, m.ID, m.OrgID, m.Status, m.Type)
	if err != nil {
		h.d.Log.Error("revoke for policy", "member", m.ID, "err", err)
		return
	}
	if !ok {
		// Revoked, promoted or otherwise changed since the policy decision.
		h.d.Log.Info("revoke for policy skipped", "member", m.ID, "reason", "changed concurrently")
		return
	}
	ev.OrgID, ev.OrgUserID = m.OrgID, m.ID
	h.d.Hooks.Events().Log(ctx, ev)
	h.touch(ctx, m.UserID)
	h.d.Notifier.UserUpdate(ctx, app.SyncOrgKeys, m.UserID, h.d.Now(), actingDeviceID)
	if h.d.Config.MailEnabled() {
		u, err1 := h.d.Store.GetUser(ctx, m.UserID)
		o, err2 := h.d.Store.GetOrganization(ctx, m.OrgID)
		if err1 == nil && err2 == nil {
			if err := mail(ctx, u.Email, o.Name); err != nil {
				h.d.Log.Error("send policy removal mail", "err", err)
			}
		}
	}
}

type policyHook struct{ h *handler }

// EnforceTwoFactorPolicy implements app.Policies: a user without 2FA loses
// the memberships of organizations requiring it (Owners/Admins exempt;
// accepted memberships only with acceptedToo), as upstream's enforce_2fa_policy.
func (p policyHook) EnforceTwoFactorPolicy(ctx context.Context, userID, actingUserID string, acceptedToo bool,
	deviceType int, ip netip.Addr) error {
	h := p.h
	ups, err := h.d.Store.ListUserPolicies(ctx, userID, policyTwoFactor, model.MembershipAccepted, model.MembershipConfirmed)
	if err != nil {
		return err
	}
	for _, up := range ups {
		if !up.Policy.Enabled {
			continue
		}
		m, err := h.d.Store.GetMembershipByUser(ctx, userID, up.Policy.OrgID)
		if err != nil {
			return err
		}
		if rank(m.Type) >= rank(model.MembershipAdmin) ||
			(m.Status != model.MembershipConfirmed && (!acceptedToo || m.Status != model.MembershipAccepted)) {
			continue
		}
		h.revokeForPolicy(ctx, m, app.Event{Type: evOrgUserRevoked2FANonCompliance, ActingUserID: actingUserID,
			UserID: userID, DeviceType: deviceType, IP: ip}, "", h.d.Mailer.SendTwoFactorRemovedFromOrg)
	}
	return nil
}

// checkUserAllowed enforces the two-step login and single organization
// policies when a membership becomes active (join, confirm, restore) or
// changes role (modify). Invited and revoked memberships are not checked.
//
// The Owner/Admin exemption belongs to the organization whose policy it is:
// joining as Owner or Admin exempts the user from the target organization's
// own policies only. The single organization policies of the user's other
// organizations are judged by the user's role in those organizations, as
// upstream does (SingleOrganizationPolicyRequirement.CanJoinOrganization).
func (h *handler) checkUserAllowed(ctx context.Context, st *store.Store, m *model.Membership, action string) error {
	if m.Status <= model.MembershipInvited {
		return nil
	}
	others, err := st.ListUserPolicies(ctx, m.UserID, policySingleOrg, model.MembershipAccepted, model.MembershipConfirmed)
	if err != nil {
		return httpx.Internal(err)
	}
	for _, up := range others {
		if up.Policy.OrgID != m.OrgID && rank(up.MemberType) < rank(model.MembershipAdmin) {
			return httpx.BadRequest(fmt.Sprintf("Cannot %s because another organization policy forbids it (membership %s)", action, m.ID))
		}
	}
	if rank(m.Type) >= rank(model.MembershipAdmin) {
		return nil
	}
	if p, err := st.GetPolicy(ctx, m.OrgID, policyTwoFactor); err == nil && p.Enabled {
		on, err := h.d.Hooks.TwoFactor().Enabled(ctx, m.UserID)
		if err != nil {
			return httpx.Internal(err)
		}
		if !on {
			return httpx.BadRequest(fmt.Sprintf("Cannot %s because 2FA is required (membership %s)", action, m.ID))
		}
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return httpx.Internal(err)
	}
	if p, err := st.GetPolicy(ctx, m.OrgID, policySingleOrg); err == nil && p.Enabled {
		n, err := st.CountOtherMemberships(ctx, m.UserID, m.OrgID, action != "modify")
		if err != nil {
			return httpx.Internal(err)
		}
		if n > 0 {
			return httpx.BadRequest(fmt.Sprintf("Cannot %s because the organization policy forbids being part of other organization (membership %s)", action, m.ID))
		}
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return httpx.Internal(err)
	}
	return nil
}

// resetPasswordAutoEnroll: the account recovery policy requires enrolment
// on accept. It holds with and without mail: every join goes through the
// accept route, so a member who joins while mail is off is enrolled for the
// day mail (and with it account recovery) is turned on.
func (h *handler) resetPasswordAutoEnroll(ctx context.Context, orgID string) (bool, error) {
	p, err := h.d.Store.GetPolicy(ctx, orgID, policyResetPassword)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil || !p.Enabled {
		return false, err
	}
	var d struct {
		AutoEnrollEnabled bool `json:"autoEnrollEnabled"`
	}
	_ = json.Unmarshal([]byte(p.Data), &d)
	return d.AutoEnrollEnabled, nil
}

// syncPolicies is the "policies" section of /api/sync: the policies of the
// organizations the user is a confirmed member of.
func (h *handler) syncPolicies(ctx context.Context, userID string) (any, error) {
	ups, err := h.d.Store.ListUserPolicies(ctx, userID, -1, model.MembershipConfirmed)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, up := range ups {
		out = append(out, policyJSON(up.Policy))
	}
	return out, nil
}

// ---- app.Policies ----

// applicable returns the enabled policies of type t that apply to the user:
// accepted or confirmed memberships, Owners/Admins exempt where upstream
// exempts them.
func (p policyHook) applicable(ctx context.Context, userID string, t app.PolicyType) ([]*model.OrgPolicy, error) {
	ups, err := p.h.d.Store.ListUserPolicies(ctx, userID, int(t), model.MembershipAccepted, model.MembershipConfirmed)
	if err != nil {
		return nil, err
	}
	var out []*model.OrgPolicy
	for _, up := range ups {
		if adminExempt(int(t)) && rank(up.MemberType) >= rank(model.MembershipAdmin) {
			continue
		}
		out = append(out, up.Policy)
	}
	return out, nil
}

func (p policyHook) Applies(ctx context.Context, userID string, t app.PolicyType) (bool, error) {
	ps, err := p.applicable(ctx, userID, t)
	return len(ps) > 0, err
}

func (p policyHook) PolicyData(ctx context.Context, userID string, t app.PolicyType) ([]string, error) {
	ps, err := p.applicable(ctx, userID, t)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, pol := range ps {
		out = append(out, pol.Data)
	}
	return out, nil
}

// MasterPasswordPolicy merges every applicable master password policy into
// the strictest one: the largest numbers and every requirement.
func (p policyHook) MasterPasswordPolicy(ctx context.Context, userID string) (map[string]any, error) {
	ps, err := p.applicable(ctx, userID, app.PolicyMasterPassword)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"object": "masterPasswordPolicy"}
	var minC, minL *int
	flags := map[string]bool{}
	keys := []string{"requireLower", "requireUpper", "requireNumbers", "requireSpecial", "enforceOnLogin"}
	found := false
	for _, pol := range ps {
		var d map[string]json.RawMessage
		if json.Unmarshal([]byte(pol.Data), &d) != nil || d == nil {
			continue
		}
		found = true
		for k, dst := range map[string]**int{"minComplexity": &minC, "minLength": &minL} {
			var v *int
			if json.Unmarshal(d[k], &v) == nil && v != nil && (*dst == nil || *v > **dst) {
				*dst = v
			}
		}
		for _, k := range keys {
			var b bool
			if json.Unmarshal(d[k], &b) == nil && b {
				flags[k] = true
			}
		}
	}
	if !found {
		return out, nil
	}
	out["minComplexity"], out["minLength"] = minC, minL
	for _, k := range keys {
		out[k] = flags[k]
	}
	return out, nil
}
