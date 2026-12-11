package orgs

import (
	"encoding/json"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/model"
)

// JSON shapes, following bitwarden/server's response models
// (OrganizationResponseModel, ProfileOrganizationResponseModel,
// OrganizationUserUserDetailsResponseModel, CollectionResponseModel, ...)
// as vaultwarden fills them for a self-hosted server.

func (h *handler) orgJSON(o *model.Organization) map[string]any {
	return map[string]any{
		"id":                                   o.ID,
		"identifier":                           nil,
		"name":                                 o.Name,
		"seats":                                nil,
		"maxCollections":                       nil,
		"maxStorageGb":                         32767,
		"use2fa":                               true,
		"useCustomPermissions":                 h.cfg.customRoles,
		"useDirectory":                         false,
		"useEvents":                            h.cfg.events,
		"useGroups":                            h.cfg.groups,
		"useTotp":                              true,
		"usePolicies":                          true,
		"useScim":                              false,
		"useSso":                               false,
		"useKeyConnector":                      false,
		"usePasswordManager":                   true,
		"useSecretsManager":                    false,
		"selfHost":                             true,
		"useApi":                               true,
		"useDisableSMAdsForUsers":              true,
		"useInviteLinks":                       false,
		"useMyItems":                           false,
		"useOrganizationDomains":               false,
		"usePam":                               false,
		"usePhishingBlocker":                   false,
		"useRiskInsights":                      false,
		"useAdminSponsoredFamilies":            false,
		"hasPublicAndPrivateKeys":              o.PrivateKey != nil && o.PublicKey != nil,
		"useResetPassword":                     h.d.Config.MailEnabled(),
		"allowAdminAccessToAllCollectionItems": true,
		"limitCollectionCreation":              true,
		"limitCollectionDeletion":              true,
		"limitItemDeletion":                    false,
		"businessName":                         o.Name,
		"businessAddress1":                     nil,
		"businessAddress2":                     nil,
		"businessAddress3":                     nil,
		"businessCountry":                      nil,
		"businessTaxNumber":                    nil,
		"maxAutoscaleSeats":                    nil,
		"maxAutoscaleSmSeats":                  nil,
		"maxAutoscaleSmServiceAccounts":        nil,
		"secretsManagerPlan":                   nil,
		"smSeats":                              nil,
		"smServiceAccounts":                    nil,
		"billingEmail":                         o.BillingEmail,
		"planType":                             6, // Custom plan
		"usersGetPremium":                      true,
		"object":                               "organization",
	}
}

// permissionsJSON is the "permissions" object of a member.
func (h *handler) permissionsJSON(m *model.Membership) map[string]any {
	shown := h.shownPerms(m)
	p := map[string]any{"manageSso": false, "manageScim": false}
	for _, k := range allPerms {
		p[k.jsonKey()] = shown[k]
	}
	return p
}

// profileOrgJSON is one entry of the profile's "organizations".
func (h *handler) profileOrgJSON(m *model.Membership, o *model.Organization) map[string]any {
	var key any
	if m.AKey != "" {
		key = m.AKey
	}
	return map[string]any{
		"id":                                   o.ID,
		"identifier":                           nil,
		"name":                                 o.Name,
		"seats":                                nil,
		"maxCollections":                       nil,
		"usersGetPremium":                      true,
		"use2fa":                               true,
		"useDirectory":                         false,
		"useEvents":                            h.cfg.events,
		"useGroups":                            h.cfg.groups,
		"useTotp":                              true,
		"useScim":                              false,
		"usePolicies":                          true,
		"useApi":                               true,
		"selfHost":                             true,
		"hasPublicAndPrivateKeys":              o.PrivateKey != nil && o.PublicKey != nil,
		"organizationKeyId":                    o.KeyID,
		"resetPasswordEnrolled":                m.ResetPasswordKey != nil,
		"useResetPassword":                     h.d.Config.MailEnabled(),
		"ssoBound":                             false,
		"useSso":                               false,
		"ssoEnabled":                           false,
		"useKeyConnector":                      false,
		"useSecretsManager":                    false,
		"usePasswordManager":                   true,
		"useCustomPermissions":                 h.cfg.customRoles,
		"useActivateAutofillPolicy":            false,
		"useAdminSponsoredFamilies":            false,
		"useRiskInsights":                      false,
		"useDisableSMAdsForUsers":              true,
		"useInviteLinks":                       false,
		"useMyItems":                           false,
		"useOrganizationDomains":               false,
		"usePam":                               false,
		"usePhishingBlocker":                   false,
		"useAutomaticUserConfirmation":         false,
		"organizationUserId":                   m.ID,
		"providerId":                           nil,
		"providerName":                         nil,
		"providerType":                         nil,
		"familySponsorshipFriendlyName":        nil,
		"familySponsorshipAvailable":           false,
		"isAdminInitiated":                     false,
		"productTierType":                      3, // Enterprise
		"keyConnectorEnabled":                  false,
		"keyConnectorUrl":                      nil,
		"familySponsorshipLastSyncDate":        nil,
		"familySponsorshipValidUntil":          nil,
		"familySponsorshipToDelete":            nil,
		"accessSecretsManager":                 false,
		"accessPam":                            false,
		"limitCollectionCreation":              rank(m.Type) < rank(model.MembershipManager) || !m.AccessAll,
		"limitCollectionDeletion":              true,
		"limitItemDeletion":                    false,
		"allowAdminAccessToAllCollectionItems": true,
		"userIsClaimedByOrganization":          false,
		"permissions":                          h.permissionsJSON(m),
		"maxStorageGb":                         32767,
		"userId":                               m.UserID,
		"key":                                  key,
		"status":                               m.Status,
		"type":                                 clientType(m.Type),
		"enabled":                              true,
		"object":                               "profileOrganization",
	}
}

func memberCollectionJSON(a access, colID string) map[string]any {
	return map[string]any{"id": colID, "readOnly": a.ReadOnly, "hidePasswords": a.HidePasswords, "manage": a.Manage}
}

func collectionJSON(c *model.Collection) map[string]any {
	typ := 0
	if c.DefaultUserID != nil {
		typ = 1 // DefaultUserCollection ("My Items")
	}
	return map[string]any{
		"externalId":                 c.ExternalID,
		"id":                         c.ID,
		"organizationId":             c.OrgID,
		"name":                       c.Name,
		"type":                       typ,
		"defaultUserCollectionEmail": c.DefaultUserCollectionEmail,
		"object":                     "collection",
	}
}

func collectionDetailsJSON(c *model.Collection, a access) map[string]any {
	j := collectionJSON(c)
	j["object"] = "collectionDetails"
	j["readOnly"] = a.ReadOnly
	j["hidePasswords"] = a.HidePasswords
	j["manage"] = a.Manage
	return j
}

func groupJSON(g *model.Group) map[string]any {
	return map[string]any{
		"id":             g.ID,
		"organizationId": g.OrgID,
		"name":           g.Name,
		"accessAll":      g.AccessAll,
		"externalId":     g.ExternalID,
		"object":         "group",
	}
}

func policyJSON(p *model.OrgPolicy) map[string]any {
	var data any
	if p.Data != "" {
		if err := json.Unmarshal([]byte(p.Data), &data); err != nil {
			data = nil
		}
	}
	j := map[string]any{
		"id":             p.ID,
		"organizationId": p.OrgID,
		"type":           p.Type,
		"data":           data,
		"enabled":        p.Enabled,
		"revisionDate":   accounts.FormatDate(p.RevisionDate),
		"object":         "policy",
	}
	if p.Type == policyResetPassword {
		j["canToggleState"] = true
	}
	return j
}

func eventJSON(e *model.Event) map[string]any {
	return map[string]any{
		"type":                   e.Type,
		"userId":                 e.UserID,
		"organizationId":         e.OrgID,
		"cipherId":               e.CipherID,
		"collectionId":           e.CollectionID,
		"groupId":                e.GroupID,
		"organizationUserId":     e.OrgUserID,
		"actingUserId":           e.ActUserID,
		"date":                   accounts.FormatDate(e.Date),
		"deviceType":             e.DeviceType,
		"ipAddress":              e.IPAddress,
		"policyId":               e.PolicyID,
		"providerId":             e.ProviderID,
		"providerUserId":         e.ProviderUserID,
		"providerOrganizationId": e.ProviderOrgID,
		"sendId":                 e.SendID,
		"object":                 "event",
	}
}

// bulkResult is one entry of a bulk member operation response.
func bulkResult(object, id string, err error) map[string]any {
	msg := ""
	if err != nil {
		msg = clientMessage(err)
	}
	return map[string]any{"object": object, "id": id, "error": msg}
}
