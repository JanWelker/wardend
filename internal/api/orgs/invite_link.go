package orgs

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Invitation links.
//
// A membership becomes Accepted only through POST .../users/{id}/accept with
// a signed invitation token, sent by the invited user's own client. With mail
// the token travels in the invitation mail, as upstream. Without mail it
// cannot be delivered, so the link is handed to whoever invites (this route,
// or the server admin page) to pass on out of band. With mail the token in
// the mailed link proves control of the address (registration treats it as
// a verified address), so this route does not hand it to the inviter then. vaultwarden instead
// accepts existing accounts on the inviter's word when mail is off, which let
// any user put an organization, its policies and later its items into a
// stranger's account; see docs/differences.md.

// inviteURL builds the web vault link that accepts the invitation of member
// m. existing selects the web vault's route for a person who already has an
// account (log in, then accept) or not (register, then accept).
func inviteURL(d *app.Deps, o *model.Organization, m *model.Membership, email, token string, existing bool) string {
	q := url.Values{
		"email": {email}, "organizationName": {o.Name}, "organizationId": {o.ID},
		"organizationUserId": {m.ID}, "token": {token},
		"initOrganization": {"false"}, "orgUserHasExistingUser": {boolString(existing)},
	}
	return strings.TrimRight(d.Config.Domain, "/") + "/#/accept-organization/?" + q.Encode()
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// inviteLink answers GET .../users/{memberId}/invite-link: the invitation
// links of an Invited member, for an inviter who must deliver them without
// mail. Both variants are returned, because which one fits would tell the
// inviter whether the address has an account; upstream never tells them
// that before the invitation is accepted. The link only works for the
// invited person: accepting needs their login and the token is bound to
// their account. With mail enabled the link travels by mail only (400).
func (h *handler) inviteLink(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	if h.d.Config.MailEnabled() {
		return httpx.BadRequest("Invitation links are sent by mail; reinvite the member to send a new one.")
	}
	m, err := h.member(r, r.PathValue("memberId"))
	if err != nil {
		return err
	}
	if m.Status != model.MembershipInvited {
		return httpx.BadRequest("The user is already accepted or confirmed to the organization")
	}
	if err := h.canManageRole(org(r).M, m.Type); err != nil {
		return err
	}
	o, err := h.loadOrg(r)
	if err != nil {
		return err
	}
	u, err := h.d.Store.GetUser(ctx, m.UserID)
	if err != nil {
		return httpx.Internal(err)
	}
	tok, err := h.inviteToken(u, o.ID, m.ID, m.InvitedByEmail)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, map[string]any{
		"object":     "organizationUserInviteLink",
		"id":         m.ID,
		"email":      u.Email,
		"loginUrl":   inviteURL(h.d, o, m, u.Email, tok, true),
		"signupUrl":  inviteURL(h.d, o, m, u.Email, tok, false),
		"expiration": h.d.Now().Add(h.d.Config.InvitationLifetime).UTC().Format(store.TimeFormat),
	})
}

// PendingInvitation is an Invited membership with the link that accepts it.
type PendingInvitation struct {
	MemberID string
	Email    string
	// HasAccount: the address already has an account (the link logs in
	// rather than registers).
	HasAccount bool
	URL        string
}

// PendingInvitations returns the Invited memberships of the organization with
// a fresh invitation link each, for the server admin page. The server admin
// sees every account anyway, so the link is the one that fits the address.
func PendingInvitations(ctx context.Context, d *app.Deps, orgID string) ([]PendingInvitation, error) {
	o, err := d.Store.GetOrganization(ctx, orgID)
	if err != nil {
		return nil, err
	}
	ms, err := d.Store.ListOrgMemberships(ctx, orgID)
	if err != nil {
		return nil, err
	}
	h := &handler{d: d}
	out := []PendingInvitation{}
	for _, m := range ms {
		if m.Status != model.MembershipInvited {
			continue
		}
		u, err := d.Store.GetUser(ctx, m.UserID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		tok, err := h.inviteToken(u, o.ID, m.ID, m.InvitedByEmail)
		if err != nil {
			return nil, err
		}
		has := u.HasMasterPassword()
		out = append(out, PendingInvitation{MemberID: m.ID, Email: u.Email, HasAccount: has,
			URL: inviteURL(d, o, m, u.Email, tok, has)})
	}
	return out, nil
}
