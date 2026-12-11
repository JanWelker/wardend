package orgs_test

import (
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/model"
)

// TestCollectedEventsKeepServerTime: client-uploaded events
// (POST /events/collect) carry the server's receipt time and ignore the
// client date, as upstream does. Otherwise a member could back-date the
// "exported the organization vault" / "viewed password" events they cause
// out of the window an auditor queries (and reorder the log).
func TestCollectedEventsKeepServerTime(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	u := e.NewUser("u@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, u, model.MembershipUser, nil)

	now := e.Clock.Now().UTC()
	backdated := now.Add(-6*24*time.Hour - time.Hour)
	if st := status(u, "POST", "/events/collect", []any{map[string]any{
		"type": 1602, "date": backdated.Format("2006-01-02T15:04:05.000Z"), "organizationId": o.ID,
	}}); st != 200 && st != 204 {
		t.Fatalf("collect: %d", st)
	}
	// What an auditor sees when looking at the last 24 hours.
	var recent map[string]any
	q := "?start=" + now.Add(-24*time.Hour).Format(time.RFC3339) + "&end=" + now.Add(time.Hour).Format(time.RFC3339)
	owner.MustGetJSON(o.path("/events"+q), &recent)
	found := false
	for _, ev := range recent["data"].([]any) {
		if ev.(map[string]any)["type"] == float64(1602) {
			found = true
		}
	}
	if !found {
		t.Errorf("an organization export done just now is not in the last 24h of the event log: the member back-dated it to %s",
			backdated.Format(time.RFC3339))
	}
}
