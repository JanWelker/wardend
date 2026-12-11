package emergency_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/emergency"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// invited creates an Invited row directly (with mail off the API links existing
// users at once) and returns its id.
func invited(t testing.TB, srv *testutil.Server, grantor *testutil.Client, email string, typ, days int) string {
	t.Helper()
	now := srv.Clock.Now()
	e := &model.EmergencyAccess{ID: crypto.NewUUID(), GrantorID: grantor.UserID, Email: &email, Type: typ, Status: 0, WaitTimeDays: days, UpdatedAt: now, CreatedAt: now}
	if err := srv.Deps.Store.CreateEmergencyAccess(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	return e.ID
}

// inviteToken signs the token the invite mail would carry.
func inviteToken(t testing.TB, srv *testutil.Server, grantor *testutil.Client, id, email string) string {
	t.Helper()
	c := &auth.EmergencyInviteClaims{Email: email, EmergencyID: id, GrantorName: grantor.Email, GrantorEmail: grantor.Email}
	c.Subject = id
	tok, err := srv.Deps.Auth.Sign(auth.KindEmergencyInvite, c, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

type fixture struct {
	srv         *testutil.Server
	alice, bob  *testutil.Client
	id          string
	cipherPlain string
}

func newFixture(t *testing.T, typ int, opts ...func(*config.Config)) *fixture {
	t.Helper()
	srv := testutil.NewServer(t, opts...)
	f := &fixture{srv: srv, alice: srv.NewUser("alice@example.com"), bob: srv.NewUser("bob@example.com"), cipherPlain: "top secret"}
	_, err := srv.Deps.Store.DB().Exec(`INSERT INTO ciphers (uuid, created_at, updated_at, user_uuid, atype, name, data)
		VALUES ('c1', '2026-01-01T00:00:00.000000Z', '2026-01-01T00:00:00.000000Z', ?, 2, ?, '{"Type":0}')`,
		f.alice.UserID, f.alice.UserKey.EncryptString(f.cipherPlain))
	if err != nil {
		t.Fatal(err)
	}
	f.invite(typ, 2)
	return f
}

func (f *fixture) invite(typ, days int) {
	f.id = invited(f.srv.T, f.srv, f.alice, "bob@example.com", typ, days)
	var list struct{ Data []struct{ ID string } }
	f.alice.MustGetJSON("/api/emergency-access/trusted", &list)
	if len(list.Data) != 1 || list.Data[0].ID != f.id {
		f.srv.T.Fatalf("trusted: %+v", list)
	}
}

func (f *fixture) p(c *testutil.Client, action string) int {
	return c.PostJSON("/api/emergency-access/"+f.id+"/"+action, nil, nil)
}

func (f *fixture) acceptAndConfirm() {
	t := f.srv.T
	tok := inviteToken(t, f.srv, f.alice, f.id, "bob@example.com")
	if st := f.bob.PostJSON("/api/emergency-access/"+f.id+"/accept", map[string]any{"token": tok}, nil); st != 200 && st != 204 {
		t.Fatalf("accept: %d", st)
	}
	if _, ok := f.srv.Mailer.Last("EmergencyInviteAccepted", "alice@example.com"); !ok {
		t.Fatal("no accepted mail")
	}
	key, err := testutil.RSAEncrypt(f.bob.PublicKey, f.alice.UserKey.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if st := f.alice.PostJSON("/api/emergency-access/"+f.id+"/confirm", map[string]any{"key": key}, nil); st != 200 {
		t.Fatalf("confirm: %d", st)
	}
}

// advance moves the clock and logs in again: access tokens expire meanwhile.
func (f *fixture) advance(d time.Duration) {
	f.srv.Clock.Advance(d)
	f.alice.MustLogin()
	f.bob.MustLogin()
}

// pastCoolingOff moves the clock past the cooling-off after a confirm, so the
// grantor may approve by hand.
func (f *fixture) pastCoolingOff() { f.advance(emergency.DefaultMinDelay) }

func (f *fixture) runJob() {
	if err := emergency.ApproveExpired(context.Background(), f.srv.Deps); err != nil {
		f.srv.T.Fatal(err)
	}
}

func TestViewFlow(t *testing.T) {
	f := newFixture(t, 0)
	// Before accept/confirm nothing works.
	for _, a := range []string{"initiate", "view", "takeover", "approve"} {
		if st := f.p(f.bob, a); st/100 == 2 {
			t.Fatalf("%s before accept succeeded", a)
		}
	}
	f.acceptAndConfirm()
	if st := f.p(f.bob, "view"); st != 400 {
		t.Fatalf("view before initiate: %d", st)
	}
	if st := f.p(f.bob, "initiate"); st != 200 {
		t.Fatalf("initiate: %d", st)
	}
	if _, ok := f.srv.Mailer.Last("EmergencyRecoveryInitiated", "alice@example.com"); !ok {
		t.Fatal("no initiated mail")
	}
	if st := f.p(f.bob, "view"); st != 400 {
		t.Fatalf("view before approval: %d", st)
	}
	f.advance(36 * time.Hour)
	f.runJob()
	if st := f.p(f.bob, "view"); st != 400 {
		t.Fatalf("view before wait time over: %d", st)
	}
	f.advance(13 * time.Hour)
	f.runJob()
	for _, k := range []string{"EmergencyRecoveryTimedOut"} {
		if _, ok := f.srv.Mailer.Last(k, "alice@example.com"); !ok {
			t.Fatalf("missing %s", k)
		}
	}
	if _, ok := f.srv.Mailer.Last("EmergencyRecoveryApproved", "bob@example.com"); !ok {
		t.Fatal("missing approved mail")
	}
	var v struct {
		Object       string
		KeyEncrypted string
		Ciphers      []struct {
			ID, Name   string
			Edit       bool
			SecureNote map[string]any
		}
	}
	if st := f.p(f.bob, "view"); st != 200 {
		t.Fatalf("view: %d", st)
	}
	f.bob.MustPostJSON("/api/emergency-access/"+f.id+"/view", nil, &v)
	if v.Object != "emergencyAccessView" || len(v.Ciphers) != 1 || v.Ciphers[0].Edit {
		t.Fatalf("view: %+v", v)
	}
	raw, err := testutil.RSADecrypt(f.bob.RSA, v.KeyEncrypted)
	if err != nil {
		t.Fatal(err)
	}
	name, err := testutil.SymmetricKeyFromBytes(raw).DecryptString(v.Ciphers[0].Name)
	if err != nil || name != f.cipherPlain {
		t.Fatalf("decrypt: %q %v", name, err)
	}
	// A view grant never allows takeover.
	if st := f.p(f.bob, "takeover"); st != 400 {
		t.Fatalf("takeover on view grant: %d", st)
	}
	if st := f.bob.PostJSON("/api/emergency-access/"+f.id+"/password", map[string]any{"newMasterPasswordHash": "x", "key": testutil.EncSym}, nil); st != 400 {
		t.Fatalf("password on view grant: %d", st)
	}
	if st := f.bob.GetJSON("/api/emergency-access/"+f.id+"/policies", nil); st != 400 {
		t.Fatalf("policies on view grant: %d", st)
	}
	// Reject returns to confirmed and closes access again.
	if st := f.p(f.alice, "reject"); st != 200 {
		t.Fatalf("reject: %d", st)
	}
	if st := f.p(f.bob, "view"); st != 400 {
		t.Fatalf("view after reject: %d", st)
	}
	if st := f.p(f.alice, "approve"); st != 400 {
		t.Fatalf("approve after reject: %d", st)
	}
}

func TestTakeoverFlow(t *testing.T) {
	f := newFixture(t, 1)
	f.acceptAndConfirm()
	f.p(f.bob, "initiate")
	f.pastCoolingOff()
	if st := f.p(f.alice, "approve"); st != 200 {
		t.Fatalf("approve: %d", st)
	}
	srv := f.srv
	if _, err := srv.Deps.Store.DB().Exec(`INSERT INTO twofactor (uuid, user_uuid, atype, enabled, data) VALUES ('t1', ?, 0, 1, '{}')`, f.alice.UserID); err != nil {
		t.Fatal(err)
	}
	if st := f.p(f.bob, "view"); st != 400 {
		t.Fatalf("view on takeover grant: %d", st)
	}
	var tk map[string]any
	f.bob.MustPostJSON("/api/emergency-access/"+f.id+"/takeover", nil, &tk)
	if tk["object"] != "emergencyAccessTakeover" || tk["salt"] != "alice@example.com" || tk["kdfIterations"] != float64(testutil.ClientKDFIter) {
		t.Fatalf("takeover: %v", tk)
	}
	raw, err := testutil.RSADecrypt(f.bob.RSA, tk["keyEncrypted"].(string))
	if err != nil {
		t.Fatal(err)
	}
	userKey := testutil.SymmetricKeyFromBytes(raw)
	newPW := "brand new password"
	mk := testutil.MasterKey(newPW, "alice@example.com", testutil.ClientKDFIter)
	newHash := testutil.MasterPasswordHash(mk, newPW)
	wrapped := testutil.StretchMasterKey(mk).Encrypt(userKey.Bytes())

	// Wrong KDF is refused.
	bad := map[string]any{"kdfType": 0, "iterations": 1}
	if st := f.bob.PostJSON("/api/emergency-access/"+f.id+"/password", map[string]any{
		"authenticationData": map[string]any{"salt": "alice@example.com", "kdf": bad, "masterPasswordAuthenticationHash": newHash},
		"unlockData":         map[string]any{"salt": "alice@example.com", "kdf": bad, "masterKeyWrappedUserKey": wrapped},
	}, nil); st != 400 {
		t.Fatalf("bad kdf: %d", st)
	}
	kdf := map[string]any{"kdfType": 0, "iterations": testutil.ClientKDFIter}
	st := f.bob.PostJSON("/api/emergency-access/"+f.id+"/password", map[string]any{
		"authenticationData": map[string]any{"salt": "alice@example.com", "kdf": kdf, "masterPasswordAuthenticationHash": newHash},
		"unlockData":         map[string]any{"salt": "alice@example.com", "kdf": kdf, "masterKeyWrappedUserKey": wrapped},
	}, nil)
	if st != 204 && st != 200 {
		t.Fatalf("password: %d", st)
	}
	f.srv.RequireLogoutPush(t, f.alice.UserID, 0)
	// Old session dead, old password dead, new password works, 2FA gone.
	if st := f.alice.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Fatalf("old token: %d", st)
	}
	if st, _ := f.alice.Login(); st == 200 {
		t.Fatal("old password still works")
	}
	form := f.alice.LoginForm()
	form.Set("password", newHash)
	if st, out := f.alice.Token(form); st != 200 {
		t.Fatalf("new login: %d %v", st, out)
	}
	var n int
	srv.Deps.Store.DB().QueryRow(`SELECT COUNT(*) FROM twofactor WHERE user_uuid=?`, f.alice.UserID).Scan(&n)
	if n != 0 {
		t.Fatal("2FA not removed")
	}
	_ = url.Values{}
}

func TestStateViolations(t *testing.T) {
	f := newFixture(t, 1)
	// Invited: grantee cannot do anything, grantor cannot confirm/approve.
	if st := f.p(f.alice, "confirm"); st != 400 {
		t.Fatalf("confirm invited: %d", st)
	}
	if st := f.p(f.alice, "approve"); st != 400 {
		t.Fatalf("approve invited: %d", st)
	}
	if st := f.alice.PostJSON("/api/emergency-access/"+f.id+"/confirm", map[string]any{"key": testutil.EncRSA}, nil); st != 400 {
		t.Fatalf("confirm invited: %d", st)
	}
	f.acceptAndConfirm()
	// Accepting twice / grantor initiating.
	if st := f.p(f.alice, "initiate"); st != 404 {
		t.Fatalf("grantor initiate: %d", st)
	}
	if st := f.p(f.alice, "approve"); st != 400 {
		t.Fatalf("approve before initiate: %d", st)
	}
	f.p(f.bob, "initiate")
	if st := f.p(f.bob, "initiate"); st != 400 {
		t.Fatalf("double initiate: %d", st)
	}
	if st := f.p(f.bob, "approve"); st != 404 {
		t.Fatalf("grantee approve: %d", st)
	}
	if st := f.p(f.bob, "takeover"); st != 400 {
		t.Fatalf("takeover before approval: %d", st)
	}
	f.p(f.alice, "reject")
	f.advance(100 * 24 * time.Hour)
	f.runJob()
	if st := f.p(f.bob, "takeover"); st != 400 {
		t.Fatalf("takeover after reject: %d", st)
	}
	// Bounds.
	if st := f.alice.PutJSON("/api/emergency-access/"+f.id, map[string]any{"type": 1, "waitTimeDays": 91}, nil); st != 400 {
		t.Fatalf("wait 91: %d", st)
	}
	if st := f.alice.PutJSON("/api/emergency-access/"+f.id, map[string]any{"type": "Takeover", "waitTimeDays": 7}, nil); st != 200 {
		t.Fatalf("update: %d", st)
	}
	if st := f.bob.PutJSON("/api/emergency-access/"+f.id, map[string]any{"type": 0, "waitTimeDays": 1}, nil); st != 404 {
		t.Fatalf("grantee update: %d", st)
	}
}

func TestCrossUser(t *testing.T) {
	f := newFixture(t, 0)
	f.acceptAndConfirm()
	f.p(f.bob, "initiate")
	f.pastCoolingOff()
	f.p(f.alice, "approve")
	carol := f.srv.NewUser("carol@example.com")
	base := "/api/emergency-access/" + f.id
	for _, c := range []struct{ m, path string }{
		{"GET", base}, {"PUT", base}, {"POST", base}, {"DELETE", base}, {"POST", base + "/delete"},
		{"POST", base + "/reinvite"}, {"POST", base + "/confirm"}, {"POST", base + "/initiate"},
		{"POST", base + "/approve"}, {"POST", base + "/reject"}, {"POST", base + "/view"},
		{"POST", base + "/takeover"}, {"POST", base + "/password"}, {"GET", base + "/policies"},
		{"POST", base + "/accept"},
	} {
		body := map[string]any{"type": 0, "waitTimeDays": 3, "key": testutil.EncRSA, "token": "x", "newMasterPasswordHash": "h"}
		st := carol.JSON(c.m, c.path, body, nil)
		if st != 404 && st != 400 {
			t.Errorf("%s %s by third user: %d", c.m, c.path, st)
		}
		if st == 400 && c.path != base+"/accept" {
			t.Errorf("%s %s should be 404, got 400", c.m, c.path)
		}
	}
	var l struct{ Data []any }
	carol.MustGetJSON("/api/emergency-access/trusted", &l)
	if len(l.Data) != 0 {
		t.Fatal("carol sees grants")
	}
	carol.MustGetJSON("/api/emergency-access/granted", &l)
	if len(l.Data) != 0 {
		t.Fatal("carol sees granted")
	}
	// Still intact for the real parties; either party may delete.
	if st := f.p(f.bob, "view"); st != 200 {
		t.Fatalf("view: %d", st)
	}
	if st := f.bob.Delete("/api/emergency-access/"+f.id, nil); st/100 != 2 {
		t.Fatalf("grantee delete: %d", st)
	}
	if st := f.p(f.bob, "view"); st != 404 {
		t.Fatalf("view after delete: %d", st)
	}
}

func TestInviteTokenWrongEmail(t *testing.T) {
	f := newFixture(t, 0)
	carol := f.srv.NewUser("carol@example.com")
	tok := inviteToken(t, f.srv, f.alice, f.id, "bob@example.com")
	if st := carol.PostJSON("/api/emergency-access/"+f.id+"/accept", map[string]any{"token": tok}, nil); st != 400 {
		t.Fatalf("carol accept: %d", st)
	}
	// Token for another invite id with bob's login.
	if st := f.bob.PostJSON("/api/emergency-access/"+f.id+"/accept", map[string]any{"token": "garbage"}, nil); st != 400 {
		t.Fatalf("garbage token: %d", st)
	}
	if st := f.alice.PostJSON("/api/emergency-access/invite", map[string]any{"email": "alice@example.com", "type": 0, "waitTimeDays": 1}, nil); st != 400 {
		t.Fatalf("self invite: %d", st)
	}
	if st := f.alice.PostJSON("/api/emergency-access/invite", map[string]any{"email": "bob@example.com", "type": 0, "waitTimeDays": 1}, nil); st != 400 {
		t.Fatalf("duplicate invite: %d", st)
	}
	if st := f.p(f.alice, "reinvite"); st != 204 && st != 200 {
		t.Fatalf("reinvite: %d", st)
	}
	// Reinvite with mail off links an existing user; a second reinvite is then refused.
	if st := f.p(f.alice, "reinvite"); st != 400 {
		t.Fatalf("reinvite after accept: %d", st)
	}
}

func TestRegistrationThroughInviteWithSignupsClosed(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.SignupsAllowed = false })
	alice := srv.NewClient("alice@example.com")
	// Alice needs an account: register while open via direct config flip is not
	// possible, so insert through the registration path of an allowed config.
	srv.Config.SignupsAllowed = true
	alice.MustRegister()
	alice.MustLogin()
	srv.Config.SignupsAllowed = false

	dave := srv.NewClient("dave@example.com")
	if st, _ := dave.Register(); st == 200 {
		t.Fatal("dave registered with signups closed")
	}
	// Row only (no invitations-table entry): the OnRegistrationAllowed hook alone must open signup.
	invited(t, srv, alice, "dave@example.com", 0, 1)
	if st, err := dave.Register(); err != nil {
		t.Fatalf("dave register with invite: %d %v", st, err)
	}
	dave.MustLogin()
	// The registration verified the email, so the invite is linked (accepted).
	var l struct{ Data []struct{ Status int } }
	dave.MustGetJSON("/api/emergency-access/granted", &l)
	if len(l.Data) != 1 || l.Data[0].Status != 1 {
		t.Fatalf("granted: %+v", l)
	}
}

func TestNoMailAutoAccept(t *testing.T) {
	srv := testutil.NewServer(t)
	alice, bob := srv.NewUser("alice@example.com"), srv.NewUser("bob@example.com")
	if st := alice.PostJSON("/api/emergency-access/invite", map[string]any{"email": "bob@example.com", "type": "Takeover", "waitTimeDays": 3}, nil); st/100 != 2 {
		t.Fatalf("invite: %d", st)
	}
	var l struct{ Data []struct{ Status, Type int } }
	bob.MustGetJSON("/api/emergency-access/granted", &l)
	if len(l.Data) != 1 || l.Data[0].Status != 1 || l.Data[0].Type != 1 {
		t.Fatalf("granted: %+v", l)
	}
}

func TestDisabled(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.EmergencyAccessAllowed = false })
	alice := srv.NewUser("alice@example.com")
	srv.NewUser("bob@example.com")
	if st := alice.PostJSON("/api/emergency-access/invite", map[string]any{"email": "bob@example.com", "type": 0, "waitTimeDays": 3}, nil); st != 400 {
		t.Fatalf("invite when disabled: %d", st)
	}
	var l struct{ Data []any }
	alice.MustGetJSON("/api/emergency-access/trusted", &l)
	if len(l.Data) != 0 {
		t.Fatal("list not empty")
	}
}

func TestReminder(t *testing.T) {
	f := newFixture(t, 0)
	f.acceptAndConfirm()
	// wait 2 days
	f.p(f.bob, "initiate")
	if err := emergency.SendReminders(context.Background(), f.srv.Deps); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.srv.Mailer.Last("EmergencyRecoveryReminder", ""); ok {
		t.Fatal("reminder too early")
	}
	f.advance(25 * time.Hour)
	emergency.SendReminders(context.Background(), f.srv.Deps)
	if _, ok := f.srv.Mailer.Last("EmergencyRecoveryReminder", "alice@example.com"); !ok {
		t.Fatal("no reminder")
	}
	f.srv.Mailer.Reset()
	emergency.SendReminders(context.Background(), f.srv.Deps)
	if _, ok := f.srv.Mailer.Last("EmergencyRecoveryReminder", ""); ok {
		t.Fatal("duplicate reminder")
	}
}

func FuzzInviteType(f *testing.F) {
	for _, s := range []string{`1`, `"View"`, `"x"`, `null`, `{}`, `[1]`, `1.5`, `-0`} {
		f.Add(s)
	}
	srv := testutil.NewServer(f)
	alice := srv.NewUser("alice@example.com")
	f.Fuzz(func(t *testing.T, typ string) {
		alice.T = t
		resp := alice.Do("POST", "/api/emergency-access/invite", stringsReader(`{"email":"zed@example.com","waitTimeDays":1,"type":`+typ+`}`))
		resp.Body.Close()
		if resp.StatusCode >= 500 {
			t.Fatalf("status %d for %s", resp.StatusCode, typ)
		}
	})
}

func stringsReader(s string) *strings.Reader { return strings.NewReader(s) }

// With mail enabled the invite goes out by mail and only the invited
// address can redeem its token.
func TestInviteWithMail(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com" })
	alice, bob, carol := srv.NewUser("alice@example.com"), srv.NewUser("bob@example.com"), srv.NewUser("carol@example.com")
	if st := alice.PostJSON("/api/emergency-access/invite", map[string]any{"email": "Bob@Example.com", "type": 0, "waitTimeDays": 2}, nil); st/100 != 2 {
		t.Fatalf("invite: %d", st)
	}
	m, ok := srv.Mailer.Last("EmergencyInvite", "bob@example.com")
	if !ok {
		t.Fatal("no invite mail")
	}
	id, tok := m.Args["emergencyID"].(string), m.Args["token"].(string)
	if m.Args["userID"] != bob.UserID || id == "" || tok == "" {
		t.Fatalf("invite mail args: %v", m.Args)
	}
	// Still invited: mail on means no automatic linking.
	var g struct{ Status int }
	alice.MustGetJSON("/api/emergency-access/"+id, &g)
	if g.Status != 0 {
		t.Fatalf("status after invite: %d", g.Status)
	}
	if st := carol.PostJSON("/api/emergency-access/"+id+"/accept", map[string]any{"token": tok}, nil); st/100 == 2 {
		t.Fatalf("other user accepted bob's invite: %d", st)
	}
	if st := bob.PostJSON("/api/emergency-access/"+id+"/accept", map[string]any{"token": "garbage"}, nil); st != 400 {
		t.Fatalf("bad token: %d", st)
	}
	if st := bob.PostJSON("/api/emergency-access/"+id+"/accept", map[string]any{"token": tok}, nil); st/100 != 2 {
		t.Fatalf("accept: %d", st)
	}
	if _, ok := srv.Mailer.Last("EmergencyInviteAccepted", "alice@example.com"); !ok {
		t.Fatal("no accepted mail")
	}
	if st := bob.PostJSON("/api/emergency-access/"+id+"/accept", map[string]any{"token": tok}, nil); st/100 == 2 {
		t.Fatal("token accepted twice")
	}
	if st := alice.PostJSON("/api/emergency-access/"+id+"/reinvite", nil, nil); st != 400 {
		t.Fatalf("reinvite after accept: %d", st)
	}
	// An address without an account gets a mail too (no user id in it).
	if st := alice.PostJSON("/api/emergency-access/invite", map[string]any{"email": "dave@example.com", "type": 1, "waitTimeDays": 2}, nil); st/100 != 2 {
		t.Fatalf("invite new: %d", st)
	}
	if m, ok := srv.Mailer.Last("EmergencyInvite", "dave@example.com"); !ok || m.Args["userID"] != "" {
		t.Fatalf("invite mail for new user: %v %v", ok, m.Args)
	}
}

// The grantee of an approved View grant gets signed download URLs for the
// attachments of the grantor's personal ciphers, and nothing else.
func TestViewAttachment(t *testing.T) {
	f := newFixture(t, 0)
	carol := f.srv.NewUser("carol@example.com")
	var c map[string]any
	f.alice.MustPostJSON("/api/ciphers", map[string]any{"type": 2, "name": f.alice.UserKey.EncryptString("with file"),
		"secureNote": map[string]any{"type": 0}}, &c)
	cid := c["id"].(string)
	aid := f.alice.UploadAttachment(cid, f.alice.UserKey, "doc.txt", []byte("encrypted file bytes"))
	var c2 map[string]any
	f.alice.MustPostJSON("/api/ciphers", map[string]any{"type": 2, "name": f.alice.UserKey.EncryptString("other"),
		"secureNote": map[string]any{"type": 0}}, &c2)
	cid2 := c2["id"].(string)
	var cc map[string]any
	carol.MustPostJSON("/api/ciphers", map[string]any{"type": 2, "name": carol.UserKey.EncryptString("carol's"),
		"secureNote": map[string]any{"type": 0}}, &cc)
	carolAtt := carol.UploadAttachment(cc["id"].(string), carol.UserKey, "c.txt", []byte("carol bytes"))

	path := func(cipher, att string) string {
		return "/api/emergency-access/" + f.id + "/" + cipher + "/attachment/" + att
	}
	f.acceptAndConfirm()
	if st := f.bob.GetJSON(path(cid, aid), nil); st != 400 {
		t.Fatalf("before approval: %d", st)
	}
	if st := f.p(f.bob, "initiate"); st != 200 {
		t.Fatalf("initiate: %d", st)
	}
	f.pastCoolingOff()
	if st := f.p(f.alice, "approve"); st != 200 {
		t.Fatalf("approve: %d", st)
	}
	// The view lists the attachment without a usable download token.
	var v struct{ Ciphers []map[string]any }
	f.bob.MustPostJSON("/api/emergency-access/"+f.id+"/view", nil, &v)
	found := false
	for _, x := range v.Ciphers {
		if x["id"] == cid {
			atts, _ := x["attachments"].([]any)
			found = len(atts) == 1 && atts[0].(map[string]any)["id"] == aid
		}
	}
	if !found {
		t.Fatalf("view lacks the attachment: %v", v.Ciphers)
	}

	var a map[string]any
	if st := f.bob.GetJSON(path(cid, aid), &a); st != 200 || a["object"] != "attachment" || a["id"] != aid {
		t.Fatalf("attachment: %d %v", st, a)
	}
	if st, body := f.srv.Download(a["url"].(string)); st != 200 || string(body) != "encrypted file bytes" {
		t.Fatalf("download: %d %q", st, body)
	}
	for name, tc := range map[string]struct {
		c      *testutil.Client
		cipher string
		att    string
	}{
		"other user":                   {carol, cid, aid},
		"grantor himself":              {f.alice, cid, aid},
		"attachment of another cipher": {f.bob, cid2, aid},
		"cipher of another user":       {f.bob, cc["id"].(string), carolAtt},
		"other user's att, own cipher": {f.bob, cid, carolAtt},
		"unknown cipher":               {f.bob, crypto.NewUUID(), aid},
		"malformed cipher id":          {f.bob, "..", aid},
	} {
		if st := tc.c.GetJSON(path(tc.cipher, tc.att), nil); st/100 == 2 {
			t.Errorf("%s: %d", name, st)
		}
	}
}

// A takeover grant does not give attachment access through this endpoint,
// as upstream (only View grants list ciphers).
func TestViewAttachmentNotForTakeover(t *testing.T) {
	f := newFixture(t, 1)
	var c map[string]any
	f.alice.MustPostJSON("/api/ciphers", map[string]any{"type": 2, "name": f.alice.UserKey.EncryptString("x"),
		"secureNote": map[string]any{"type": 0}}, &c)
	aid := f.alice.UploadAttachment(c["id"].(string), f.alice.UserKey, "x", []byte("x"))
	f.acceptAndConfirm()
	f.p(f.bob, "initiate")
	f.pastCoolingOff()
	f.p(f.alice, "approve")
	if st := f.bob.GetJSON("/api/emergency-access/"+f.id+"/"+c["id"].(string)+"/attachment/"+aid, nil); st != 400 {
		t.Fatalf("takeover grant: %d", st)
	}
}
