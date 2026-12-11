package orgs

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/store"
)

type orgKeysReq struct {
	EncryptedPrivateKey string `json:"encryptedPrivateKey"`
	PublicKey           string `json:"publicKey"`
}

func (k *orgKeysReq) valid() bool {
	return k != nil && accounts.ValidEncString(k.EncryptedPrivateKey, accounts.MaxKeyLen) &&
		validPublicKey(k.PublicKey)
}

// validPublicKey: base64 SPKI of an RSA key (crypto.ValidPublicKey). Keys of
// organizations stored before this check are served as they are.
func validPublicKey(s string) bool { return crypto.ValidPublicKey(s) }

func validOrgName(n string) bool {
	n = strings.TrimSpace(n)
	return n != "" && len([]rune(n)) <= maxOrgNameLen
}

type passwordReq struct {
	MasterPasswordHash string `json:"masterPasswordHash"`
	OTP                string `json:"otp"`
}

// checkPassword verifies the caller's master password hash from the body.
func (h *handler) checkPassword(w http.ResponseWriter, r *http.Request) error {
	var req passwordReq
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	u := auth.User(r.Context())
	if req.MasterPasswordHash == "" {
		return httpx.BadRequest("Master password hash is required.")
	}
	return accounts.CheckPasswordLimited(r.Context(), h.d, u, req.MasterPasswordHash)
}

func (h *handler) createOrg(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		Name           string      `json:"name"`
		BillingEmail   string      `json:"billingEmail"`
		CollectionName string      `json:"collectionName"`
		Key            string      `json:"key"`
		Keys           *orgKeysReq `json:"keys"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if !h.d.Config.CanCreateOrg(u.Email) {
		return httpx.BadRequest("User not allowed to create organizations")
	}
	if ok, err := (policyHook{h}).Applies(ctx, u.ID, app.PolicySingleOrg); err != nil {
		return httpx.Internal(err)
	} else if ok {
		return httpx.BadRequest("You may not create an organization. You belong to an organization which has a policy that prohibits you from being a member of any other organization.")
	}
	if !validOrgName(req.Name) {
		return httpx.BadRequest("The Name field is required and must be at most 50 characters.")
	}
	billing := store.NormalizeEmail(req.BillingEmail)
	if !accounts.ValidEmail(billing) {
		return httpx.BadRequest("The BillingEmail field is not a valid e-mail address.")
	}
	if !accounts.ValidEncString(req.Key, accounts.MaxEncStringLen) {
		return httpx.BadRequest("The Key field is required.")
	}
	if !accounts.ValidEncString(req.CollectionName, maxNameLen) {
		return httpx.BadRequest("The CollectionName field is required.")
	}
	o := &model.Organization{ID: crypto.NewUUID(), Name: strings.TrimSpace(req.Name), BillingEmail: billing}
	if req.Keys != nil {
		if !req.Keys.valid() {
			return httpx.BadRequest("Invalid organization keys.")
		}
		o.PrivateKey, o.PublicKey = &req.Keys.EncryptedPrivateKey, &req.Keys.PublicKey
	}
	m := &model.Membership{ID: crypto.NewUUID(), UserID: u.ID, OrgID: o.ID, AccessAll: true, AKey: req.Key,
		Status: model.MembershipConfirmed, Type: model.MembershipOwner}
	c := &model.Collection{ID: crypto.NewUUID(), OrgID: o.ID, Name: req.CollectionName}
	err := h.tx(ctx, func(tx *store.Store) error {
		if err := tx.CreateOrganization(ctx, o); err != nil {
			return err
		}
		if err := tx.CreateMembership(ctx, m); err != nil {
			return err
		}
		return tx.CreateCollection(ctx, c)
	})
	if err != nil {
		return httpx.Internal(err)
	}
	h.touch(ctx, u.ID)
	return httpx.JSON(w, h.orgJSON(o))
}

func (h *handler) loadOrg(r *http.Request) (*model.Organization, error) {
	o, err := h.d.Store.GetOrganization(r.Context(), org(r).OrgID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errNoOrg
		}
		return nil, httpx.Internal(err)
	}
	return o, nil
}

func (h *handler) getOrg(w http.ResponseWriter, r *http.Request) error {
	o, err := h.loadOrg(r)
	if err != nil {
		return err
	}
	return httpx.JSON(w, h.orgJSON(o))
}

func (h *handler) putOrg(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var req struct {
		Name         string      `json:"name"`
		BillingEmail string      `json:"billingEmail"`
		Keys         *orgKeysReq `json:"keys"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	o, err := h.loadOrg(r)
	if err != nil {
		return err
	}
	if !validOrgName(req.Name) {
		return httpx.BadRequest("The Name field is required and must be at most 50 characters.")
	}
	billing := store.NormalizeEmail(req.BillingEmail)
	if !accounts.ValidEmail(billing) {
		return httpx.BadRequest("The BillingEmail field is not a valid e-mail address.")
	}
	o.Name, o.BillingEmail = strings.TrimSpace(req.Name), billing
	if err := h.d.Store.UpdateOrganization(ctx, o); err != nil {
		return httpx.Internal(err)
	}
	// The key pair can be added once, never replaced; a request for an
	// organization that already has one leaves it alone.
	if req.Keys.valid() && o.PublicKey == nil && o.PrivateKey == nil {
		switch err := h.d.Store.SetOrganizationKeys(ctx, o.ID, req.Keys.EncryptedPrivateKey, req.Keys.PublicKey); {
		case err == nil:
			o.PrivateKey, o.PublicKey = &req.Keys.EncryptedPrivateKey, &req.Keys.PublicKey
		case !errors.Is(err, store.ErrConflict):
			return httpx.Internal(err)
		}
	}
	h.touchOrg(ctx, o.ID)
	h.logEvent(r, app.Event{Type: evOrganizationUpdated})
	return httpx.JSON(w, h.orgJSON(o))
}

func (h *handler) deleteOrg(w http.ResponseWriter, r *http.Request) error {
	if err := h.checkPassword(w, r); err != nil {
		return err
	}
	oc := org(r)
	if err := DeleteOrganization(r.Context(), h.d, oc.OrgID, actingDevice(r)); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errNoOrg
		}
		return httpx.Internal(err)
	}
	h.d.Log.Info("organization deleted", "org", oc.OrgID, "by", oc.User.ID)
	return httpx.NoContent(w)
}

// DeleteOrganization deletes an organization with everything in it; it is
// the one implementation used by the owner's DELETE route and by the admin
// page. The database rows go in one transaction (store.DeleteOrganization).
// The attachment files of its ciphers are removed only after the commit:
// a failed transaction must not lose files of ciphers that still exist,
// while a file left behind by a crash between commit and removal is merely
// unreachable (its cipher row is gone). Every former member's revision date
// is bumped and their clients are told to sync their organization keys,
// which makes them drop the organization and its items. actingDeviceID (may
// be empty) is the device that is not notified. store.ErrNotFound when the
// organization does not exist.
func DeleteOrganization(ctx context.Context, d *app.Deps, orgID, actingDeviceID string) error {
	var members []string
	var rm *app.Removal
	// store.DeleteOrganization joins this transaction, so the attachment
	// directories are marked for removal before it commits (app.Removal).
	err := d.Store.Tx(ctx, func(tx *store.Store) error {
		files, ms, err := tx.DeleteOrganization(ctx, orgID)
		if err != nil {
			return err
		}
		members = ms
		rm = d.PrepareRemoval(storage.Attachments, files...)
		if f := afterOrgFilesMarked.Load(); f != nil {
			return (*f)()
		}
		return nil
	})
	if err != nil {
		rm.Cancel()
		return err
	}
	rm.Done()
	now := d.Now()
	if err := d.Store.TouchUsers(ctx, members, now); err != nil {
		d.Log.Error("touch users", "err", err)
	}
	for _, id := range members {
		d.Notifier.UserUpdate(ctx, app.SyncOrgKeys, id, now, actingDeviceID)
	}
	return nil
}

func (h *handler) leaveOrg(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	oc := org(r)
	if oc.M.Type == model.MembershipOwner {
		if err := h.ensureNotLastOwner(r, oc.M, "The last owner can't leave"); err != nil {
			return err
		}
	}
	err := h.keepingOwner(ctx, oc.OrgID, "The last owner can't leave", func(tx *store.Store) error {
		return tx.DeleteMembership(ctx, oc.M.ID, oc.OrgID)
	})
	if err != nil {
		return err
	}
	h.logEvent(r, app.Event{Type: evOrgUserLeft, OrgUserID: oc.M.ID})
	h.touch(ctx, oc.User.ID)
	h.notifyOrgKeys(r, oc.User.ID)
	return httpx.NoContent(w)
}

// keepingOwner runs fn in a transaction and rolls it back when the
// organization would be left without a confirmed owner. The transaction
// (BEGIN IMMEDIATE) serialises concurrent demotions, which a check before
// the write would not.
func (h *handler) keepingOwner(ctx context.Context, orgID, msg string, fn func(tx *store.Store) error) error {
	err := h.tx(ctx, func(tx *store.Store) error {
		if err := fn(tx); err != nil {
			return err
		}
		n, err := tx.CountConfirmedOwners(ctx, orgID)
		if err != nil {
			return err
		}
		if n < 1 {
			return httpx.BadRequest(msg)
		}
		return nil
	})
	var he *httpx.Error
	if err != nil && !errors.As(err, &he) {
		return httpx.Internal(err)
	}
	return err
}

// ensureNotLastOwner refuses when m is a confirmed owner and the only one.
func (h *handler) ensureNotLastOwner(r *http.Request, m *model.Membership, msg string) error {
	if m.Type != model.MembershipOwner || m.Status != model.MembershipConfirmed {
		return nil
	}
	n, err := h.d.Store.CountConfirmedOwners(r.Context(), m.OrgID)
	if err != nil {
		return httpx.Internal(err)
	}
	if n <= 1 {
		return httpx.BadRequest(msg)
	}
	return nil
}

func (h *handler) getPublicKey(w http.ResponseWriter, r *http.Request) error {
	o, err := h.loadOrg(r)
	if err != nil {
		return err
	}
	return httpx.JSON(w, map[string]any{"object": "organizationPublicKey", "publicKey": o.PublicKey})
}

func (h *handler) postOrgKeys(w http.ResponseWriter, r *http.Request) error {
	var req orgKeysReq
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if !req.valid() {
		return httpx.BadRequest("Invalid organization keys.")
	}
	o, err := h.loadOrg(r)
	if err != nil {
		return err
	}
	// The guard is in the UPDATE; checking the loaded row first would let
	// parallel requests all pass and the last one replace the key pair.
	switch err := h.d.Store.SetOrganizationKeys(r.Context(), o.ID, req.EncryptedPrivateKey, req.PublicKey); {
	case errors.Is(err, store.ErrConflict):
		return httpx.BadRequest("Organization Keys already exist")
	case err != nil:
		return httpx.Internal(err)
	}
	o.PrivateKey, o.PublicKey = &req.EncryptedPrivateKey, &req.PublicKey
	h.touchOrg(r.Context(), o.ID)
	return httpx.JSON(w, map[string]any{"object": "organizationKeys", "publicKey": o.PublicKey, "privateKey": o.PrivateKey})
}

func (h *handler) getPrivateKey(w http.ResponseWriter, r *http.Request) error {
	o, err := h.loadOrg(r)
	if err != nil {
		return err
	}
	return httpx.JSON(w, map[string]any{"object": "organizationPrivateKey", "privateKey": o.PrivateKey})
}

func (h *handler) postOrgKeyID(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		OrganizationKeyID string `json:"organizationKeyId"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if req.OrganizationKeyID == "" || len(req.OrganizationKeyID) > 100 {
		return httpx.BadRequest("Invalid organization key id.")
	}
	ok, err := h.d.Store.SetOrganizationKeyID(r.Context(), org(r).OrgID, req.OrganizationKeyID)
	if err != nil {
		return httpx.Internal(err)
	}
	if ok {
		return httpx.NoContent(w)
	}
	o, err := h.loadOrg(r)
	if err != nil {
		return err
	}
	if o.KeyID != nil && *o.KeyID == req.OrganizationKeyID {
		return httpx.NoContent(w)
	}
	return httpx.Errorf(http.StatusConflict, "Organization key id is already set.")
}

// apiKey answers both "view" and "rotate" of the organization API key.
//
// Deviation from upstream: the key is stored as a SHA-256 hash and can be
// shown only once, so viewing it issues a new key (invalidating the old one
// and every access token issued for it), as accounts does for personal keys.
func (h *handler) apiKey(w http.ResponseWriter, r *http.Request) error {
	if err := h.checkPassword(w, r); err != nil {
		return err
	}
	key := crypto.RandomAlnum(30)
	k, err := h.d.Store.SetOrgAPIKey(r.Context(), org(r).OrgID, crypto.HashToken(key), h.d.Now())
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, map[string]any{"apiKey": key, "revisionDate": accounts.FormatDate(k.RevisionDate), "object": "apiKey"})
}

func (h *handler) autoEnrollStatus(w http.ResponseWriter, r *http.Request) error {
	auto, err := h.resetPasswordAutoEnroll(r.Context(), org(r).OrgID)
	if err != nil {
		return httpx.Internal(err)
	}
	id := org(r).OrgID
	return httpx.JSON(w, map[string]any{"id": id, "identifier": id, "resetPasswordEnabled": auto})
}

func (h *handler) billingWarnings(w http.ResponseWriter, _ *http.Request) error {
	return httpx.JSON(w, map[string]any{"freeTrial": nil, "inactiveSubscription": nil, "resellerRenewal": nil, "taxId": nil})
}

func (h *handler) selfHostMetadata(w http.ResponseWriter, _ *http.Request) error {
	return httpx.JSON(w, map[string]any{"isOnSecretsManagerStandalone": false, "organizationOccupiedSeats": 0})
}

// plans answers just enough for the web vault to create an organization.
func (h *handler) plans(w http.ResponseWriter, _ *http.Request) error {
	plan := func(product int) map[string]any {
		return map[string]any{"object": "plan", "type": 0, "product": product, "name": "Free",
			"nameLocalizationKey": "planNameFree", "bitwardenProduct": product, "maxUsers": 0,
			"descriptionLocalizationKey": "planDescFree"}
	}
	return httpx.JSON(w, list([]any{plan(0), plan(1)}))
}

// ssoVerified answers which organization's SSO an email belongs to. Without
// SSO none; with SSO the one instance-wide provider, under the fixed
// identifier vaultwarden uses (sso.FakeOrgID), whatever the email: the
// clients then start the SSO flow without asking for an identifier.
func (h *handler) ssoVerified(w http.ResponseWriter, _ *http.Request) error {
	if !h.d.Config.SSO.Enabled {
		return httpx.JSON(w, list([]any{}))
	}
	const fakeOrgID = "00000000-01DC-01DC-01DC-000000000000" // sso.FakeOrgID; orgs does not import sso
	return httpx.JSON(w, list([]any{map[string]any{
		"organizationIdentifier": fakeOrgID, "organizationName": fakeOrgID,
		"domainName": h.d.Config.DomainURL.Hostname(), "object": "verifiedOrganizationDomainSsoDetails",
	}}))
}

// myCollections is GET /api/collections: the caller's collections.
func (h *handler) myCollections(w http.ResponseWriter, r *http.Request) error {
	cols, err := h.userCollections(r.Context(), auth.User(r.Context()).ID)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, list(cols))
}

// clientMessage is the client-visible message of err.
func clientMessage(err error) string {
	var he *httpx.Error
	if errors.As(err, &he) && he.Status < 500 {
		return he.Message
	}
	return "An internal error occurred."
}
