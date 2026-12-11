package store

import (
	"context"
	"fmt"
	"time"

	"github.com/JanWelker/wardend/internal/model"
)

// This file is owned by the orgs module: the event log.

const eventCols = `uuid, event_type, user_uuid, org_uuid, cipher_uuid, collection_uuid, group_uuid, org_user_uuid,
	act_user_uuid, device_type, ip_address, event_date, policy_uuid, provider_uuid, provider_user_uuid,
	provider_org_uuid, send_uuid`

const eventColsE = `e.uuid, e.event_type, e.user_uuid, e.org_uuid, e.cipher_uuid, e.collection_uuid, e.group_uuid,
	e.org_user_uuid, e.act_user_uuid, e.device_type, e.ip_address, e.event_date, e.policy_uuid, e.provider_uuid,
	e.provider_user_uuid, e.provider_org_uuid, e.send_uuid`

func scanEvent(r rowScanner) (*model.Event, error) {
	e := &model.Event{}
	err := r.Scan(&e.ID, &e.Type, &e.UserID, &e.OrgID, &e.CipherID, &e.CollectionID, &e.GroupID, &e.OrgUserID,
		&e.ActUserID, &e.DeviceType, &e.IPAddress, ts(&e.Date), &e.PolicyID, &e.ProviderID, &e.ProviderUserID,
		&e.ProviderOrgID, &e.SendID)
	if err != nil {
		return nil, notFound(err)
	}
	return e, nil
}

// CreateEvent inserts e.
func (s *Store) CreateEvent(ctx context.Context, e *model.Event) error {
	_, err := s.exec(ctx, `INSERT INTO event (`+eventCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.Type, e.UserID, e.OrgID, e.CipherID, e.CollectionID, e.GroupID, e.OrgUserID, e.ActUserID,
		e.DeviceType, e.IPAddress, tv(e.Date), e.PolicyID, e.ProviderID, e.ProviderUserID, e.ProviderOrgID, e.SendID)
	if err != nil {
		return fmt.Errorf("create event: %w", err)
	}
	return nil
}

// EventQuery selects a page of events of one organization, newest first.
// Events from Start up to End inclusive; with Before set, only events
// strictly before it (the continuation token).
type EventQuery struct {
	OrgID    string
	CipherID string // only events of this cipher
	MemberID string // only events of/by this membership
	Start    time.Time
	End      time.Time
	Before   *time.Time
	Limit    int
}

// ListEvents returns the events selected by q.
func (s *Store) ListEvents(ctx context.Context, q EventQuery) ([]*model.Event, error) {
	query := `SELECT ` + eventColsE + ` FROM event e`
	args := []any{}
	where := ` WHERE e.org_uuid=? AND e.event_date>=?`
	if q.MemberID != "" {
		// Events about the membership, or done by / about its user.
		query += ` JOIN users_organizations m ON m.uuid=? AND m.org_uuid=e.org_uuid`
		args = append(args, q.MemberID)
		where += ` AND (e.act_user_uuid=m.user_uuid OR (e.send_uuid IS NULL AND (e.org_user_uuid=m.uuid OR e.user_uuid=m.user_uuid)))`
	}
	args = append(args, q.OrgID, tv(q.Start))
	if q.CipherID != "" {
		where += ` AND e.cipher_uuid=?`
		args = append(args, q.CipherID)
	}
	if q.Before != nil {
		where += ` AND e.event_date<?`
		args = append(args, tv(*q.Before))
	} else {
		where += ` AND e.event_date<=?`
		args = append(args, tv(q.End))
	}
	if q.Limit <= 0 {
		q.Limit = 30
	}
	query += where + ` ORDER BY e.event_date DESC, e.uuid DESC LIMIT ?`
	args = append(args, q.Limit)
	return collect(ctx, s, scanEvent, query, args...)
}

// DeleteEventsBefore removes events older than t and returns how many.
func (s *Store) DeleteEventsBefore(ctx context.Context, t time.Time) (int64, error) {
	return s.exec(ctx, `DELETE FROM event WHERE event_date<?`, tv(t))
}

// CipherOrgID returns the organization of a cipher ("" for a personal one).
func (s *Store) CipherOrgID(ctx context.Context, cipherID string) (string, error) {
	var org *string
	if err := s.q.QueryRowContext(ctx, `SELECT organization_uuid FROM ciphers WHERE uuid=?`, cipherID).Scan(&org); err != nil {
		return "", notFound(err)
	}
	if org == nil {
		return "", nil
	}
	return *org, nil
}

// UserCanSeeOrgCipher reports whether the organization cipher is in the
// user's vault, by the same rule as the vault module
// (UserAccess.VisibleOrgCipher).
func (s *Store) UserCanSeeOrgCipher(ctx context.Context, userID, cipherID string) (bool, error) {
	orgID, err := s.CipherOrgID(ctx, cipherID)
	if err != nil || orgID == "" {
		return false, err
	}
	ua, err := s.LoadUserAccess(ctx, userID)
	if err != nil {
		return false, err
	}
	links, err := s.CollectionsOfCipher(ctx, cipherID)
	if err != nil {
		return false, err
	}
	return ua.VisibleOrgCipher(orgID, links), nil
}
