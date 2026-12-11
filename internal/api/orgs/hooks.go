package orgs

import (
	"context"

	"github.com/JanWelker/wardend/internal/model"
)

// profileOrgs implements app.ProfileOrgs: the confirmed memberships, as
// upstream (invited, accepted and revoked ones are not part of the profile).
type profileOrgs struct{ h *handler }

func (p profileOrgs) ProfileOrganizations(ctx context.Context, userID string) ([]any, error) {
	ms, err := p.h.d.Store.ListUserMemberships(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, m := range ms {
		if m.Status != model.MembershipConfirmed {
			continue
		}
		o, err := p.h.d.Store.GetOrganization(ctx, m.OrgID)
		if err != nil {
			return nil, err
		}
		out = append(out, p.h.profileOrgJSON(m, o))
	}
	return out, nil
}
