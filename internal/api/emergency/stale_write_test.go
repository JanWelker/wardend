package emergency_test

import (
	"context"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/testutil"
)

// hookMailer runs hook once, while the timeout job is between loading its
// list of initiated grants and approving the second of them.
type hookMailer struct {
	*app.RecordingMailer
	fired bool
	hook  func(to string)
}

func (m *hookMailer) SendEmergencyRecoveryApproved(ctx context.Context, to, g string) error {
	if !m.fired {
		m.fired = true
		m.hook(to)
	}
	return m.RecordingMailer.SendEmergencyRecoveryApproved(ctx, to, g)
}

// twoExpiredGrants makes two initiated takeover grants alice->bob and
// alice->carol whose wait time is over.
func twoExpiredGrants(t *testing.T) (*fixture, *testutil.Client, string) {
	t.Helper()
	f := newFixture(t, 1)
	f.acceptAndConfirm()
	carol := f.srv.NewUser("carol@example.com")
	id2 := invited(t, f.srv, f.alice, "carol@example.com", 1, 2)
	tok := inviteToken(t, f.srv, f.alice, id2, "carol@example.com")
	if st := carol.PostJSON("/api/emergency-access/"+id2+"/accept", map[string]any{"token": tok}, nil); st != 204 && st != 200 {
		t.Fatalf("accept carol: %d", st)
	}
	key, err := testutil.RSAEncrypt(carol.PublicKey, f.alice.UserKey.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if st := f.alice.PostJSON("/api/emergency-access/"+id2+"/confirm", map[string]any{"key": key}, nil); st != 200 {
		t.Fatalf("confirm carol: %d", st)
	}
	if f.p(f.bob, "initiate") != 200 || carol.PostJSON("/api/emergency-access/"+id2+"/initiate", nil, nil) != 200 {
		t.Fatal("initiate")
	}
	f.advance(3 * 24 * time.Hour)
	carol.MustLogin()
	return f, carol, id2
}

// runJobWithHook runs the timeout job; after its first approval mail, hook
// acts on the grant the job has not reached yet (whichever it is).
func runJobWithHook(t *testing.T, f *fixture, carol *testutil.Client, id2 string, hook func(grantee *testutil.Client, id string)) (*testutil.Client, string) {
	t.Helper()
	var other *testutil.Client
	var otherID string
	m := &hookMailer{RecordingMailer: f.srv.Mailer}
	m.hook = func(to string) {
		other, otherID = carol, id2
		if to == "carol@example.com" {
			other, otherID = f.bob, f.id
		}
		hook(other, otherID)
	}
	f.srv.Deps.Mailer = m
	f.runJob()
	if other == nil {
		t.Fatal("the job approved nothing")
	}
	return other, otherID
}

// The grantor rejects after the deadline and the grantee initiates again while
// the job holds the old row: the new request must wait its full time.
func TestTimeoutJobDoesNotApproveFreshInitiation(t *testing.T) {
	f, carol, id2 := twoExpiredGrants(t)
	other, otherID := runJobWithHook(t, f, carol, id2, func(grantee *testutil.Client, id string) {
		if st := f.alice.PostJSON("/api/emergency-access/"+id+"/reject", nil, nil); st != 200 {
			t.Fatalf("reject: %d", st)
		}
		if st := grantee.PostJSON("/api/emergency-access/"+id+"/initiate", nil, nil); st != 200 {
			t.Fatalf("initiate again: %d", st)
		}
	})
	if st := other.PostJSON("/api/emergency-access/"+otherID+"/takeover", nil, nil); st == 200 {
		t.Fatal("a freshly initiated request was approved without any wait")
	}
	// It is approved once its own wait time is over.
	f.advance(3 * 24 * time.Hour)
	other.MustLogin()
	f.runJob()
	if st := other.PostJSON("/api/emergency-access/"+otherID+"/takeover", nil, nil); st != 200 {
		t.Fatalf("takeover after the full wait: %d", st)
	}
}

// The grantor downgrades Takeover to View while the job holds the old row:
// the job must not write the old type back.
func TestTimeoutJobKeepsTypeDowngrade(t *testing.T) {
	f, carol, id2 := twoExpiredGrants(t)
	other, otherID := runJobWithHook(t, f, carol, id2, func(_ *testutil.Client, id string) {
		if st := f.alice.PutJSON("/api/emergency-access/"+id, map[string]any{"type": 0, "waitTimeDays": 2}, nil); st != 200 {
			t.Fatalf("update: %d", st)
		}
	})
	if st := other.PostJSON("/api/emergency-access/"+otherID+"/takeover", nil, nil); st == 200 {
		t.Fatal("the grantor's downgrade to View was overwritten; takeover allowed")
	}
	var got struct{ Type, Status int }
	f.alice.MustGetJSON("/api/emergency-access/"+otherID, &got)
	if got.Type != 0 {
		t.Fatalf("type = %d, want View (0)", got.Type)
	}
	// The next run approves the downgraded grant as View.
	f.runJob()
	if st := other.PostJSON("/api/emergency-access/"+otherID+"/view", nil, nil); st != 200 {
		t.Fatalf("view after the next job run: %d", st)
	}
}
