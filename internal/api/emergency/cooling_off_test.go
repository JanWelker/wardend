package emergency_test

import (
	"context"
	"encoding/base64"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/emergency"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/testutil"
)

// Cooling-off, grantor notices and security-stamp invalidation: the defences
// against a stolen access token used to set up an emergency takeover
// (Cure53 BWN-15-006). See the package comment.

func withMinDelay(v string) func(*config.Config) {
	return func(c *config.Config) {
		c.Lookup = config.MapLookup(map[string]string{"WARDEND_EMERGENCY_ACCESS_MIN_DELAY": v})
	}
}

func status(t *testing.T, f *fixture) int {
	t.Helper()
	var e struct{ Status int }
	if st := f.alice.GetJSON("/api/emergency-access/"+f.id, &e); st != http.StatusOK {
		t.Fatalf("get: %d", st)
	}
	return e.Status
}

func notices(srv *testutil.Server, to string) []string {
	var out []string
	for _, m := range srv.Mailer.Sent() {
		if m.Kind == "EmergencyAccessNotice" && m.To == to {
			out = append(out, m.Args["event"].(string))
		}
	}
	return out
}

func newPasswordBody(c *testutil.Client) map[string]any {
	pw := "a brand new password"
	mk := testutil.MasterKey(pw, c.Email, testutil.ClientKDFIter)
	kdf := map[string]any{"kdfType": 0, "iterations": testutil.ClientKDFIter}
	return map[string]any{
		"authenticationData": map[string]any{"salt": c.Email, "kdf": kdf, "masterPasswordAuthenticationHash": testutil.MasterPasswordHash(mk, pw)},
		"unlockData":         map[string]any{"salt": c.Email, "kdf": kdf, "masterKeyWrappedUserKey": testutil.StretchMasterKey(mk).Encrypt(testutil.NewSymmetricKey().Bytes())},
	}
}

// With only the victim's access token, the attacker can still invite and
// confirm themselves, but approving at once is refused and the takeover only
// becomes possible after the cooling-off and the wait time, with the victim
// mailed at every step.
func TestStolenTokenCannotTakeOverAtOnce(t *testing.T) {
	srv := testutil.NewServer(t)
	victim := srv.NewUser("victim@example.com")
	mallory := srv.NewUser("mallory@example.com")
	if st := victim.PostJSON("/api/emergency-access/invite", map[string]any{"email": mallory.Email, "type": 1, "waitTimeDays": 1}, nil); st/100 != 2 {
		t.Fatalf("invite: %d", st)
	}
	var l struct{ Data []struct{ ID string } }
	victim.MustGetJSON("/api/emergency-access/trusted", &l)
	id := l.Data[0].ID
	_, tok := inviteLink(t, victim, id)
	if st := mallory.PostJSON("/api/emergency-access/"+id+"/accept", map[string]any{"token": tok}, nil); st/100 != 2 {
		t.Fatalf("accept: %d", st)
	}
	junk, err := testutil.RSAEncrypt(mallory.PublicKey, testutil.NewSymmetricKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if st := victim.PostJSON("/api/emergency-access/"+id+"/confirm", map[string]any{"key": junk}, nil); st != http.StatusOK {
		t.Fatalf("confirm: %d", st)
	}
	if st := mallory.PostJSON("/api/emergency-access/"+id+"/initiate", nil, nil); st != http.StatusOK {
		t.Fatalf("initiate: %d", st)
	}
	st, msg := victim.ErrorMessage(http.MethodPost, "/api/emergency-access/"+id+"/approve", nil)
	if st != http.StatusBadRequest || !strings.Contains(msg, "confirmed or changed recently") {
		t.Fatalf("approve during the cooling-off: %d %q", st, msg)
	}
	for _, a := range []string{"takeover", "password"} {
		if st := mallory.PostJSON("/api/emergency-access/"+id+"/"+a, newPasswordBody(victim), nil); st/100 == 2 {
			t.Fatalf("%s before approval: %d", a, st)
		}
	}
	// Every step was mailed to the victim.
	got := strings.Join(notices(srv, victim.Email), ",")
	if got != "invited,confirmed" {
		t.Errorf("notices to the grantor: %q", got)
	}
	for _, k := range []string{"EmergencyInviteAccepted", "EmergencyRecoveryInitiated"} {
		if _, ok := srv.Mailer.Last(k, victim.Email); !ok {
			t.Errorf("no %s mail to the grantor", k)
		}
	}

	// Just before the end of the cooling-off nothing is approved yet.
	srv.Clock.Advance(emergency.DefaultMinDelay - time.Minute)
	if err := emergency.ApproveExpired(context.Background(), srv.Deps); err != nil {
		t.Fatal(err)
	}
	mallory.MustLogin()
	if st := mallory.PostJSON("/api/emergency-access/"+id+"/takeover", nil, nil); st == http.StatusOK {
		t.Fatal("takeover before the cooling-off ended")
	}
	// The victim did nothing: after wait time and cooling-off the request is
	// approved, as it always was after the wait time.
	srv.Clock.Advance(2 * time.Minute)
	if err := emergency.ApproveExpired(context.Background(), srv.Deps); err != nil {
		t.Fatal(err)
	}
	mallory.MustLogin()
	if st := mallory.PostJSON("/api/emergency-access/"+id+"/takeover", nil, nil); st != http.StatusOK {
		t.Fatalf("takeover after the wait: %d", st)
	}
	if st := mallory.PostJSON("/api/emergency-access/"+id+"/password", newPasswordBody(victim), nil); st/100 != 2 {
		t.Fatalf("password: %d", st)
	}
	got = strings.Join(notices(srv, victim.Email), ",")
	if !strings.HasSuffix(got, "takeover,passwordReset") {
		t.Errorf("notices to the grantor: %q", got)
	}
	if _, ok := srv.Mailer.Last("EmergencyRecoveryTimedOut", victim.Email); !ok {
		t.Error("no timed-out mail to the grantor")
	}
}

// The configured wait time cannot shorten the cooling-off: with a delay
// longer than the wait, the automatic approval waits for the delay.
func TestCoolingOffOutlastsShortWait(t *testing.T) {
	f := newFixture(t, 1, withMinDelay("72h"))
	f.acceptAndConfirm() // wait time 2 days
	if st := f.p(f.bob, "initiate"); st != http.StatusOK {
		t.Fatalf("initiate: %d", st)
	}
	f.advance(49 * time.Hour)
	f.runJob()
	if st := f.p(f.bob, "takeover"); st == http.StatusOK {
		t.Fatal("approved after the wait time but inside the cooling-off")
	}
	if got := status(t, f); got != emergency.StatusRecoveryInitiated {
		t.Fatalf("status %d", got)
	}
	f.advance(24 * time.Hour)
	f.runJob()
	if st := f.p(f.bob, "takeover"); st != http.StatusOK {
		t.Fatalf("takeover after the cooling-off: %d", st)
	}
}

// Raising an approved View grant to Takeover arms it again: the takeover
// waits for a new cooling-off, and the grantor is told.
func TestUpgradeToTakeoverArmsAgain(t *testing.T) {
	f := newFixture(t, 0)
	f.acceptAndConfirm()
	f.p(f.bob, "initiate")
	f.pastCoolingOff()
	if st := f.p(f.alice, "approve"); st != http.StatusOK {
		t.Fatalf("approve: %d", st)
	}
	if st := f.p(f.bob, "view"); st != http.StatusOK {
		t.Fatalf("view: %d", st)
	}
	f.alice.MustPutJSON("/api/emergency-access/"+f.id, map[string]any{"type": 1, "waitTimeDays": 2}, nil)
	if st := f.p(f.bob, "takeover"); st != http.StatusBadRequest {
		t.Fatalf("takeover right after the upgrade: %d", st)
	}
	if n := notices(f.srv, f.alice.Email); len(n) == 0 || n[len(n)-1] != "changed" {
		t.Fatalf("notices: %v", n)
	}
	f.pastCoolingOff()
	if st := f.p(f.bob, "takeover"); st != http.StatusOK {
		t.Fatalf("takeover after the cooling-off: %d", st)
	}
	// A shorter wait time arms again too; a longer one does not.
	f.alice.MustPutJSON("/api/emergency-access/"+f.id, map[string]any{"type": 1, "waitTimeDays": 5}, nil)
	if st := f.p(f.bob, "takeover"); st != http.StatusOK {
		t.Fatalf("takeover after a longer wait time: %d", st)
	}
	f.alice.MustPutJSON("/api/emergency-access/"+f.id, map[string]any{"type": 1, "waitTimeDays": 1}, nil)
	if st := f.p(f.bob, "takeover"); st != http.StatusBadRequest {
		t.Fatalf("takeover right after a shorter wait time: %d", st)
	}
}

// WARDEND_EMERGENCY_ACCESS_MIN_DELAY=0 restores the upstream behaviour.
func TestNoCoolingOff(t *testing.T) {
	f := newFixture(t, 1, withMinDelay("0"))
	f.acceptAndConfirm()
	f.p(f.bob, "initiate")
	if st := f.p(f.alice, "approve"); st != http.StatusOK {
		t.Fatalf("approve: %d", st)
	}
	if st := f.p(f.bob, "takeover"); st != http.StatusOK {
		t.Fatalf("takeover: %d", st)
	}
}

func TestMinDelayConfig(t *testing.T) {
	for _, v := range []string{"-1h", "31d", "720h1s", "soon"} {
		c, err := config.Load(config.MapLookup(map[string]string{"WARDEND_DOMAIN": "http://localhost:8000", "WARDEND_EMERGENCY_ACCESS_MIN_DELAY": v}))
		if err != nil {
			t.Fatal(err)
		}
		d := &app.Deps{Config: c}
		if err := emergency.Register(httpx.NewRouter(slog.Default()), d); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}

// rotateStamp is the grantor's reaction to a stolen token: deauthorize all
// sessions (a password change does the same).
func rotateStamp(t *testing.T, f *fixture) {
	t.Helper()
	f.alice.MustPostJSON("/api/accounts/security-stamp", map[string]any{"masterPasswordHash": f.alice.PasswordHash()}, nil)
	f.alice.MustLogin()
}

// A grant confirmed with the stolen token loses its confirmation when the
// grantor rotates the security stamp within the cooling-off, even if the
// recovery was already initiated.
func TestStampRotationUndoesFreshConfirmation(t *testing.T) {
	for _, initiated := range []bool{false, true} {
		f := newFixture(t, 1)
		f.acceptAndConfirm()
		if initiated {
			f.p(f.bob, "initiate")
		}
		rotateStamp(t, f)
		// Before the job runs, the grantee cannot initiate either.
		if !initiated {
			if st := f.p(f.bob, "initiate"); st != http.StatusBadRequest {
				t.Fatalf("initiate after the rotation: %d", st)
			}
		}
		f.runJob()
		if got := status(t, f); got != emergency.StatusAccepted {
			t.Fatalf("initiated=%v: status %d, want Accepted", initiated, got)
		}
		if n := notices(f.srv, f.alice.Email); n[len(n)-1] != "unconfirmed" {
			t.Fatalf("notices: %v", n)
		}
		f.advance(10 * 24 * time.Hour)
		f.runJob()
		if st := f.p(f.bob, "takeover"); st == http.StatusOK {
			t.Fatal("takeover after the rotation")
		}
		// The grantor can confirm again.
		key, _ := testutil.RSAEncrypt(f.bob.PublicKey, f.alice.UserKey.Bytes())
		if st := f.alice.PostJSON("/api/emergency-access/"+f.id+"/confirm", map[string]any{"key": key}, nil); st != http.StatusOK {
			t.Fatalf("confirm again: %d", st)
		}
	}
}

// After the cooling-off, a rotation cancels an initiated or approved
// recovery (back to Confirmed) but keeps the contact.
func TestStampRotationCancelsRecovery(t *testing.T) {
	for _, approved := range []bool{false, true} {
		f := newFixture(t, 1)
		f.acceptAndConfirm()
		f.pastCoolingOff()
		f.p(f.bob, "initiate")
		if approved {
			if st := f.p(f.alice, "approve"); st != http.StatusOK {
				t.Fatalf("approve: %d", st)
			}
		}
		rotateStamp(t, f)
		// Refused at once, before the job sweeps.
		if st := f.p(f.bob, "takeover"); st != http.StatusBadRequest {
			t.Fatalf("approved=%v: takeover after the rotation: %d", approved, st)
		}
		f.runJob()
		if got := status(t, f); got != emergency.StatusConfirmed {
			t.Fatalf("approved=%v: status %d, want Confirmed", approved, got)
		}
		if n := notices(f.srv, f.alice.Email); n[len(n)-1] != "cancelled" {
			t.Fatalf("notices: %v", n)
		}
		if _, ok := f.srv.Mailer.Last("EmergencyRecoveryRejected", f.bob.Email); !ok {
			t.Fatal("grantee not told")
		}
		f.advance(3 * 24 * time.Hour)
		f.runJob()
		if st := f.p(f.bob, "takeover"); st == http.StatusOK {
			t.Fatal("cancelled recovery approved anyway")
		}
		// The contact stays and may ask again, with the full wait.
		if st := f.p(f.bob, "initiate"); st != http.StatusOK {
			t.Fatalf("initiate again: %d", st)
		}
	}
}

// The takeover rotates the grantor's stamp itself; that must not cancel the
// grant it was made through.
func TestTakeoverDoesNotCancelItself(t *testing.T) {
	f := newFixture(t, 1)
	f.acceptAndConfirm()
	f.p(f.bob, "initiate")
	f.pastCoolingOff()
	f.p(f.alice, "approve")
	if st := f.bob.PostJSON("/api/emergency-access/"+f.id+"/password", newPasswordBody(f.alice), nil); st/100 != 2 {
		t.Fatalf("password: %d", st)
	}
	f.runJob()
	var l struct{ Data []struct{ Status int } }
	f.bob.MustGetJSON("/api/emergency-access/granted", &l)
	if len(l.Data) != 1 || l.Data[0].Status != emergency.StatusRecoveryApproved {
		t.Fatalf("granted: %+v", l)
	}
}

// A confirm must carry a key encrypted for the grantee's RSA key.
func TestConfirmKeyFormat(t *testing.T) {
	f := newFixture(t, 1)
	tok := inviteToken(t, f.srv, f.alice, f.id, "bob@example.com")
	f.bob.MustPostJSON("/api/emergency-access/"+f.id+"/accept", map[string]any{"token": tok}, nil)
	good, err := testutil.RSAEncrypt(f.bob.PublicKey, f.alice.UserKey.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	b64 := func(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }
	for _, bad := range []string{
		"4.x", "4." + b64(255), "4." + b64(257), "2." + b64(16) + "|" + b64(64) + "|" + b64(32),
		f.alice.UserKey.EncryptString("plain"), "4." + b64(256) + "|" + b64(32), "6." + b64(256),
		"6." + b64(256) + "|" + b64(31), "9." + b64(256), "plaintext",
	} {
		if st := f.alice.PostJSON("/api/emergency-access/"+f.id+"/confirm", map[string]any{"key": bad}, nil); st != http.StatusBadRequest {
			t.Errorf("key %.20q: %d", bad, st)
		}
	}
	if st := f.alice.PostJSON("/api/emergency-access/"+f.id+"/confirm", map[string]any{"key": "6." + b64(256) + "|" + b64(32)}, nil); st != http.StatusOK {
		t.Errorf("type 6 key: %d", st)
	}
	// update with a malformed new key is refused as well
	if st := f.alice.PutJSON("/api/emergency-access/"+f.id, map[string]any{"type": 1, "waitTimeDays": 2, "keyEncrypted": "4." + b64(10)}, nil); st != http.StatusBadRequest {
		t.Errorf("update with bad key: %d", st)
	}
	if st := f.alice.PutJSON("/api/emergency-access/"+f.id, map[string]any{"type": 1, "waitTimeDays": 2, "keyEncrypted": good}, nil); st != http.StatusOK {
		t.Errorf("update with good key: %d", st)
	}
}
