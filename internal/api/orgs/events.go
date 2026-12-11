package orgs

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Event types (Bitwarden EventType).
const (
	evUserClientExportedVault = 1007

	evCollectionCreated = 1300
	evCollectionUpdated = 1301
	evCollectionDeleted = 1302

	evGroupCreated = 1400
	evGroupUpdated = 1401
	evGroupDeleted = 1402

	evOrgUserInvited                 = 1500
	evOrgUserConfirmed               = 1501
	evOrgUserUpdated                 = 1502
	evOrgUserRemoved                 = 1503
	evOrgUserUpdatedGroups           = 1504
	evOrgUserResetPasswordEnroll     = 1506
	evOrgUserResetPasswordWithdraw   = 1507
	evOrgUserAdminResetPassword      = 1508
	evOrgUserAdminResetTwoFactor     = 1519
	evOrgUserRevoked                 = 1511
	evOrgUserRestored                = 1512
	evOrgUserLeft                    = 1516
	evOrgUserSelfRevoked             = 1518
	evOrgUserRevoked2FANonCompliance = 1520
	evOrgUserRevokedSingleOrg        = 1521
	evOrgUserBannerClicked           = 1522

	evOrganizationUpdated             = 1600
	evOrganizationClientExportedVault = 1602
	evPolicyUpdated                   = 1700
)

const eventPageSize = 30

// eventLogger implements app.EventLogger.
type eventLogger struct{ h *handler }

func nz(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Log stores e. It never fails the request; errors are logged.
//
// User events (1000-1099, e.g. 2FA enabled/disabled) arrive without an
// organization; as upstream they are stored once without one and once per
// confirmed membership, so each organization's event log shows them.
func (l eventLogger) Log(ctx context.Context, e app.Event) {
	now := l.h.d.Now()
	l.h.storeEvent(ctx, e, now)
	if e.OrgID != "" || e.UserID == "" || e.Type < 1000 || e.Type > 1099 || !l.h.cfg.events {
		return
	}
	ms, err := l.h.d.Store.ListUserMemberships(ctx, e.UserID)
	if err != nil {
		l.h.d.Log.Error("list memberships for user event", "err", err)
		return
	}
	for _, m := range ms {
		if m.Status != model.MembershipConfirmed {
			continue
		}
		oe := e
		oe.OrgID, oe.OrgUserID = m.OrgID, m.ID
		l.h.storeEvent(ctx, oe, now)
	}
}

func (h *handler) storeEvent(ctx context.Context, e app.Event, at time.Time) {
	if !h.cfg.events {
		return
	}
	dt := e.DeviceType
	ev := &model.Event{
		ID: crypto.NewUUID(), Type: e.Type, UserID: nz(e.UserID), OrgID: nz(e.OrgID), CipherID: nz(e.CipherID),
		CollectionID: nz(e.CollectionID), GroupID: nz(e.GroupID), OrgUserID: nz(e.OrgUserID),
		ActUserID: nz(e.ActingUserID), DeviceType: &dt, Date: at.UTC(), PolicyID: nz(e.PolicyID),
	}
	if e.IP.IsValid() {
		ev.IPAddress = nz(e.IP.String())
	}
	if err := h.d.Store.CreateEvent(ctx, ev); err != nil {
		h.d.Log.Error("store event", "type", strconv.Itoa(e.Type), "err", httpx.LogSafe(err.Error()))
	}
}

func (h *handler) purgeOldEvents(ctx context.Context) error {
	cut := h.d.Now().AddDate(0, 0, -h.cfg.eventsDays)
	n, err := h.d.Store.DeleteEventsBefore(ctx, cut)
	if err != nil {
		return err
	}
	if n > 0 {
		h.d.Log.Info("purged old events", "count", n)
	}
	return nil
}

// parseRange reads start, end and continuationToken. Bounds are required
// like upstream; malformed values are a 400.
func parseRange(r *http.Request) (store.EventQuery, error) {
	q := r.URL.Query()
	parse := func(s string) (time.Time, bool) {
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000000Z", "2006-01-02T15:04:05"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC(), true
			}
		}
		return time.Time{}, false
	}
	start, ok1 := parse(q.Get("start"))
	end, ok2 := parse(q.Get("end"))
	if !ok1 || !ok2 {
		return store.EventQuery{}, httpx.BadRequest("Invalid start or end date")
	}
	eq := store.EventQuery{Start: start, End: end, Limit: eventPageSize}
	if tok := q.Get("continuationToken"); tok != "" {
		b, ok := parse(tok)
		if !ok {
			return store.EventQuery{}, httpx.BadRequest("Invalid continuation token")
		}
		eq.Before = &b
	}
	return eq, nil
}

func (h *handler) eventPage(w http.ResponseWriter, r *http.Request, q store.EventQuery) error {
	data := []any{}
	var cont any
	if h.cfg.events {
		evs, err := h.d.Store.ListEvents(r.Context(), q)
		if err != nil {
			return httpx.Internal(err)
		}
		for _, e := range evs {
			data = append(data, eventJSON(e))
		}
		if len(evs) == q.Limit {
			cont = eventJSON(evs[len(evs)-1])["date"]
		}
	}
	return httpx.JSON(w, map[string]any{"data": data, "object": "list", "continuationToken": cont})
}

func (h *handler) orgEvents(w http.ResponseWriter, r *http.Request) error {
	q, err := parseRange(r)
	if err != nil {
		return err
	}
	q.OrgID = org(r).OrgID
	return h.eventPage(w, r, q)
}

func (h *handler) memberEvents(w http.ResponseWriter, r *http.Request) error {
	q, err := parseRange(r)
	if err != nil {
		return err
	}
	oc := org(r)
	if _, err := h.member(r, r.PathValue("memberId")); err != nil {
		return err
	}
	q.OrgID, q.MemberID = oc.OrgID, r.PathValue("memberId")
	return h.eventPage(w, r, q)
}

// cipherEvents: only an Owner/Admin (or Custom member with Access event
// logs) of the cipher's organization gets its events. Everyone else gets an
// empty list, so cipher ids cannot be probed.
func (h *handler) cipherEvents(w http.ResponseWriter, r *http.Request) error {
	q, err := parseRange(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	cipherID := r.PathValue("cipherId")
	empty := func() error { return httpx.JSON(w, list([]any{})) }
	if !crypto.IsUUID(cipherID) {
		return empty()
	}
	orgID, err := h.d.Store.CipherOrgID(ctx, cipherID)
	if err != nil || orgID == "" {
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return httpx.Internal(err)
		}
		return empty()
	}
	m, err := h.d.Store.GetMembershipByUser(ctx, auth.User(ctx).ID, orgID)
	if err != nil || !h.adminOr(m, permAccessEventLogs) {
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return httpx.Internal(err)
		}
		return empty()
	}
	q.OrgID, q.CipherID = orgID, cipherID
	return h.eventPage(w, r, q)
}

// collectEvents is the clients' event upload (POST /events/collect). Only
// the event types upstream accepts from clients are stored, and only for
// organizations and ciphers the caller can actually reach.
func (h *handler) collectEvents(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var req []struct {
		Type           int     `json:"type"`
		Date           string  `json:"date"` // accepted for compatibility, never used
		CipherID       *string `json:"cipherId"`
		OrganizationID *string `json:"organizationId"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if !h.cfg.events {
		return httpx.NoContent(w)
	}
	if len(req) > 1000 {
		return httpx.BadRequest("Too many events.")
	}
	u, dev := auth.User(ctx), auth.Device(ctx)
	ip, _ := httpx.ClientIP(ctx)
	now := h.d.Now()
	for _, e := range req {
		// The client's date is deliberately ignored, as upstream does: an
		// event is stamped with the server's receipt time, so a member cannot
		// back-date their own exports or views out of the window an auditor
		// queries (or reorder the log).
		at := now
		ev := app.Event{Type: e.Type, ActingUserID: u.ID, IP: ip}
		if dev != nil {
			// Tokens without a device (e.g. some API-key logins) carry none;
			// the event then keeps the zero device type, as requestEvent does.
			ev.DeviceType = dev.Type
		}
		switch {
		case e.Type == evUserClientExportedVault:
			ms, err := h.d.Store.ListUserMemberships(ctx, u.ID)
			if err != nil {
				return httpx.Internal(err)
			}
			ev.UserID = u.ID
			h.storeEvent(ctx, ev, at)
			for _, m := range ms {
				if confirmed(m) {
					me := ev
					me.OrgID, me.OrgUserID = m.OrgID, m.ID
					h.storeEvent(ctx, me, at)
				}
			}
		case e.Type == evOrganizationClientExportedVault || e.Type == evOrgUserBannerClicked:
			if e.OrganizationID == nil || !crypto.IsUUID(*e.OrganizationID) {
				continue
			}
			m, err := h.d.Store.GetMembershipByUser(ctx, u.ID, *e.OrganizationID)
			if err != nil || !confirmed(m) {
				continue
			}
			ev.OrgID = m.OrgID
			if e.Type == evOrgUserBannerClicked {
				ev.OrgUserID = m.ID
			}
			h.storeEvent(ctx, ev, at)
		case (e.Type >= 1107 && e.Type <= 1114) || e.Type == 1117 || (e.Type >= 1119 && e.Type <= 1133):
			if e.CipherID == nil || !crypto.IsUUID(*e.CipherID) {
				continue
			}
			orgID, err := h.d.Store.CipherOrgID(ctx, *e.CipherID)
			if err != nil || orgID == "" {
				continue
			}
			ok, err := h.d.Store.UserCanSeeOrgCipher(ctx, u.ID, *e.CipherID)
			if err != nil {
				return httpx.Internal(err)
			}
			if !ok {
				// Admin-console reports may also view items of collections
				// the admin is not assigned to.
				m, err := h.d.Store.GetMembershipByUser(ctx, u.ID, orgID)
				if err != nil || (!fullAccess(m) && !h.hasPerm(m, permAccessReports) && !h.hasPerm(m, permEditAnyCollection)) {
					continue
				}
			}
			ev.OrgID, ev.CipherID = orgID, *e.CipherID
			h.storeEvent(ctx, ev, at)
		}
	}
	return httpx.NoContent(w)
}
