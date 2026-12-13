package accounts_test

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/store"
	"github.com/JanWelker/wardend/internal/testutil"
)

func withMail(c *config.Config) { c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com" }

func TestPasswordChangeRotatesStamp(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("alice@example.com")
	other := srv.NewClient(c.Email) // a second session on another device, same password
	other.Password, other.MasterKey, other.StretchedKey = c.Password, c.MasterKey, c.StretchedKey
	other.MustLogin()

	newPw := "a brand new password"
	mk := testutil.MasterKey(newPw, c.Email, c.KDFIter)
	newKey := testutil.StretchMasterKey(mk).Encrypt(c.UserKey.Bytes())
	kdf := map[string]any{"kdfType": 0, "iterations": c.KDFIter}
	body := map[string]any{
		"masterPasswordHash": c.PasswordHash(),
		"authenticationData": map[string]any{"salt": c.Email, "kdf": kdf,
			"masterPasswordAuthenticationHash": testutil.MasterPasswordHash(mk, newPw)},
		"unlockData": map[string]any{"salt": c.Email, "kdf": kdf, "masterKeyWrappedUserKey": newKey},
	}
	// Wrong current password is rejected.
	bad := map[string]any{"masterPasswordHash": "x", "newMasterPasswordHash": "y", "key": newKey}
	if st := c.PostJSON("/api/accounts/password", bad, nil); st != http.StatusBadRequest {
		t.Fatalf("wrong password accepted: %d", st)
	}
	oldRefresh := other.RefreshToken
	c.MustPostJSON("/api/accounts/password", body, nil)

	// Every existing token is dead now.
	if st := c.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Fatalf("old access token still valid: %d", st)
	}
	if st := other.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Fatalf("other device's token still valid: %d", st)
	}
	other.RefreshToken = oldRefresh
	if st, _ := other.Refresh(); st != http.StatusBadRequest {
		t.Fatalf("old refresh token still valid: %d", st)
	}
	if st, _ := c.Login(); st != http.StatusBadRequest {
		t.Fatalf("old password still works: %d", st)
	}
	c.Password, c.MasterKey, c.StretchedKey = newPw, mk, testutil.StretchMasterKey(mk)
	c.MustLogin()
	srv.RequireLogoutPush(t, c.UserID, 0)
}

func TestKDFChange(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("bob@example.com")
	newIter := testutil.ClientKDFIter * 2
	mk := testutil.MasterKey(c.Password, c.Email, newIter)
	kdf := map[string]any{"kdfType": 0, "iterations": newIter}
	body := map[string]any{
		"masterPasswordHash": c.PasswordHash(),
		"authenticationData": map[string]any{"salt": c.Email, "kdf": kdf,
			"masterPasswordAuthenticationHash": testutil.MasterPasswordHash(mk, c.Password)},
		"unlockData": map[string]any{"salt": c.Email, "kdf": kdf,
			"masterKeyWrappedUserKey": testutil.StretchMasterKey(mk).Encrypt(c.UserKey.Bytes())},
	}
	c.MustPostJSON("/api/accounts/kdf", body, nil)
	srv.RequireLogoutPush(t, c.UserID, 0)
	if st := c.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Fatalf("token survived KDF change: %d", st)
	}
	var pre map[string]any
	c.MustPostJSON("/identity/accounts/prelogin", map[string]any{"email": c.Email}, &pre)
	if int(pre["kdfIterations"].(float64)) != newIter {
		t.Fatalf("prelogin iterations = %v", pre["kdfIterations"])
	}
	c.KDFIter = newIter
	c.MasterKey, c.StretchedKey = mk, testutil.StretchMasterKey(mk)
	c.MustLogin()

	// Too weak is refused.
	weak := map[string]any{"kdfType": 0, "iterations": 10}
	body["masterPasswordHash"] = c.PasswordHash()
	body["authenticationData"].(map[string]any)["kdf"] = weak
	body["unlockData"].(map[string]any)["kdf"] = weak
	if st := c.PostJSON("/api/accounts/kdf", body, nil); st != http.StatusBadRequest {
		t.Fatalf("weak KDF accepted: %d", st)
	}
}

func TestSecurityStampEndpoint(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("carol@example.com")
	c.MustPostJSON("/api/accounts/security-stamp", map[string]any{"masterPasswordHash": c.PasswordHash()}, nil)
	srv.RequireLogoutPush(t, c.UserID, 0)
	if st := c.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Fatalf("token survived stamp rotation: %d", st)
	}
	if st, _ := c.Refresh(); st != http.StatusBadRequest {
		t.Fatalf("refresh survived stamp rotation: %d", st)
	}
	c.MustLogin()
}

func TestProfileUpdateAndValidation(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("dave@example.com")
	var p map[string]any
	c.MustPutJSON("/api/accounts/profile", map[string]any{"name": "Dave"}, &p)
	if p["name"] != "Dave" {
		t.Fatalf("name = %v", p["name"])
	}
	if st := c.PutJSON("/api/accounts/profile", map[string]any{"name": strings.Repeat("x", 51)}, nil); st != http.StatusBadRequest {
		t.Fatalf("long name: %d", st)
	}
	if st := c.PutJSON("/api/accounts/avatar", map[string]any{"avatarColor": "#12345g"}, nil); st != http.StatusBadRequest {
		t.Fatalf("bad color: %d", st)
	}
	c.MustPutJSON("/api/accounts/avatar", map[string]any{"avatarColor": "#aabbcc"}, &p)
	if p["avatarColor"] != "#aabbcc" {
		t.Fatalf("avatar = %v", p["avatarColor"])
	}
	var rev float64
	c.MustGetJSON("/api/accounts/revision-date", &rev)
	if rev <= 0 {
		t.Fatalf("revision date %v", rev)
	}
	// Oversized and malformed bodies are rejected at decode time.
	big := strings.NewReader(`{"name":"` + strings.Repeat("a", int(srv.Config.MaxJSONBody)) + `"}`)
	resp := c.Do(http.MethodPut, "/api/accounts/profile", big)
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: %d", resp.StatusCode)
	}
	resp = c.Do(http.MethodPut, "/api/accounts/profile", strings.NewReader(`{"name":"a"} {"name":"b"}`))
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("trailing JSON: %d", resp.StatusCode)
	}
}

func TestCrossUserIsolation(t *testing.T) {
	srv := testutil.NewServer(t)
	a := srv.NewUser("erin@example.com")
	b := srv.NewUser("frank@example.com")

	// B cannot read A's device.
	if st := b.GetJSON("/api/devices/identifier/"+a.DeviceID, nil); st != http.StatusNotFound {
		t.Fatalf("B read A's device: %d", st)
	}
	var devs struct {
		Data []map[string]any `json:"data"`
	}
	b.MustGetJSON("/api/devices", &devs)
	for _, d := range devs.Data {
		if d["identifier"] == a.DeviceID {
			t.Fatal("A's device listed for B")
		}
	}
	// Untrusting A's device id from B's session leaves A's device alone.
	b.MustPostJSON("/api/devices/untrust", map[string]any{"devices": []string{a.DeviceID}}, nil)
	// B's profile is B's.
	var p map[string]any
	b.MustGetJSON("/api/accounts/profile", &p)
	if p["email"] != b.Email {
		t.Fatalf("profile email %v", p["email"])
	}
	// Public keys are readable by authenticated users (needed for sharing),
	// but not anonymously.
	var pk map[string]any
	b.MustGetJSON("/api/users/"+a.UserID+"/public-key", &pk)
	if pk["publicKey"] != a.PublicKey {
		t.Fatal("wrong public key")
	}
	anon := srv.NewClient("anon@example.com")
	if st := anon.GetJSON("/api/users/"+a.UserID+"/public-key", nil); st != http.StatusUnauthorized {
		t.Fatalf("anonymous public key read: %d", st)
	}
	if st := b.GetJSON("/api/users/not-a-uuid/public-key", nil); st != http.StatusNotFound {
		t.Fatalf("bad id: %d", st)
	}
	// A token from A with B's... a forged/garbled token is refused.
	forged := *b
	forged.AccessToken = a.AccessToken[:len(a.AccessToken)-4] + "AAAA"
	if st := forged.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Fatalf("tampered token accepted: %d", st)
	}
}

func TestKeysEndpoints(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("gina@example.com")
	var k map[string]any
	c.MustGetJSON("/api/accounts/keys", &k)
	if k["publicKey"] != c.PublicKey || k["privateKey"] != c.EncPrivateKey || k["object"] != "keys" {
		t.Fatalf("keys = %v", k)
	}
	// Keys can only be set once.
	if st := c.PostJSON("/api/accounts/keys", map[string]any{"publicKey": "x", "encryptedPrivateKey": "2.x"}, nil); st != http.StatusBadRequest {
		t.Fatalf("overwrite keys: %d", st)
	}
	// The private key decrypts with the user key into the RSA key we made.
	der, err := c.UserKey.Decrypt(c.EncPrivateKey)
	if err != nil || len(der) == 0 {
		t.Fatalf("private key: %v", err)
	}
	enc, err := testutil.RSAEncrypt(c.PublicKey, []byte("org key"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := testutil.RSADecrypt(c.RSA, enc); err != nil || string(pt) != "org key" {
		t.Fatalf("rsa roundtrip: %v", err)
	}
}

func TestEmailChange(t *testing.T) {
	srv := testutil.NewServer(t, withMail)
	c := srv.NewUser("hank@example.com")
	srv.NewUser("taken@example.com")

	// A registered address must be indistinguishable from a free one: same
	// status and body, no token mailed to it (its owner gets a notice), and
	// the second step cannot be completed.
	probe := func(email string) (int, string) {
		return c.ErrorMessage("POST", "/api/accounts/email-token", map[string]any{
			"masterPasswordHash": c.PasswordHash(), "newEmail": email})
	}
	stTaken, msgTaken := probe("taken@example.com")
	stFree, msgFree := probe("free@example.com")
	if stTaken != stFree || msgTaken != msgFree || stTaken != http.StatusOK {
		t.Fatalf("email-token distinguishes registered addresses: taken -> %d %q, free -> %d %q", stTaken, msgTaken, stFree, msgFree)
	}
	if _, ok := srv.Mailer.Last("ChangeEmail", "taken@example.com"); ok {
		t.Fatal("a change-email token was mailed to a registered address")
	}
	if _, ok := srv.Mailer.Last("ChangeEmailExisting", "taken@example.com"); !ok {
		t.Fatal("the owner of the registered address got no notice")
	}
	if _, ok := srv.Mailer.Last("ChangeEmail", "free@example.com"); !ok {
		t.Fatal("no token mailed to the free address")
	}
	if st, msg := probe("taken@example.com"); st != http.StatusOK {
		t.Fatalf("repeat probe: %d %q", st, msg)
	}
	takenMK := testutil.MasterKey(c.Password, "taken@example.com", c.KDFIter)
	for _, email := range []string{"taken@example.com", "free@example.com"} {
		probe(email)
		st, msg := c.ErrorMessage("POST", "/api/accounts/email", map[string]any{
			"masterPasswordHash":    c.PasswordHash(),
			"newEmail":              email,
			"newMasterPasswordHash": testutil.MasterPasswordHash(takenMK, c.Password),
			"key":                   testutil.StretchMasterKey(takenMK).Encrypt(c.UserKey.Bytes()),
			"token":                 "123456",
		})
		if st != http.StatusBadRequest || msg != "Token mismatch" {
			t.Fatalf("step two for %s: %d %q", email, st, msg)
		}
	}
	c.MustPostJSON("/api/accounts/email-token", map[string]any{
		"masterPasswordHash": c.PasswordHash(), "newEmail": "Hank2@Example.com"}, nil)
	m, ok := srv.Mailer.Last("ChangeEmail", "hank2@example.com")
	if !ok {
		t.Fatal("no change-email mail")
	}
	token := m.Args["token"].(string)
	u, _ := srv.Deps.Store.GetUserByEmail(t.Context(), c.Email)
	if u.EmailNewToken == nil || *u.EmailNewToken == token {
		t.Fatal("email token stored in clear")
	}

	newEmail := "hank2@example.com"
	mk := testutil.MasterKey(c.Password, newEmail, c.KDFIter)
	body := map[string]any{
		"masterPasswordHash":    c.PasswordHash(),
		"newEmail":              newEmail,
		"newMasterPasswordHash": testutil.MasterPasswordHash(mk, c.Password),
		"key":                   testutil.StretchMasterKey(mk).Encrypt(c.UserKey.Bytes()),
		"token":                 "000000",
	}
	if token == "000000" {
		body["token"] = "111111"
	}
	// A wrong code voids the pending change.
	if st := c.PostJSON("/api/accounts/email", body, nil); st != http.StatusBadRequest {
		t.Fatalf("wrong token: %d", st)
	}
	body["token"] = token
	if st := c.PostJSON("/api/accounts/email", body, nil); st != http.StatusBadRequest {
		t.Fatalf("voided token accepted: %d", st)
	}
	c.MustPostJSON("/api/accounts/email-token", map[string]any{
		"masterPasswordHash": c.PasswordHash(), "newEmail": newEmail}, nil)
	m, _ = srv.Mailer.Last("ChangeEmail", newEmail)
	body["token"] = m.Args["token"]
	c.MustPostJSON("/api/accounts/email", body, nil)
	srv.RequireLogoutPush(t, c.UserID, 0)

	if st := c.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Fatal("token survived email change")
	}
	c.Email, c.MasterKey, c.StretchedKey = newEmail, mk, testutil.StretchMasterKey(mk)
	c.MustLogin()
}

// A security-stamp rotation (here a deauthorize) ends a pending e-mail
// change: its code no longer completes the change in a later session.
func TestStampRotationClearsPendingEmailChange(t *testing.T) {
	srv := testutil.NewServer(t, withMail)
	c := srv.NewUser("jill@example.com")
	newEmail := "jill2@example.com"
	c.MustPostJSON("/api/accounts/email-token", map[string]any{
		"masterPasswordHash": c.PasswordHash(), "newEmail": newEmail}, nil)
	m, ok := srv.Mailer.Last("ChangeEmail", newEmail)
	if !ok {
		t.Fatal("no change-email mail")
	}
	c.MustPostJSON("/api/accounts/security-stamp", map[string]any{"masterPasswordHash": c.PasswordHash()}, nil)
	u, _ := srv.Deps.Store.GetUserByEmail(t.Context(), c.Email)
	if u.EmailNew != nil || u.EmailNewToken != nil || u.EmailNewTokenExpiresAt != nil {
		t.Fatal("pending e-mail change survived the stamp rotation")
	}
	c.MustLogin()
	mk := testutil.MasterKey(c.Password, newEmail, c.KDFIter)
	st, msg := c.ErrorMessage("POST", "/api/accounts/email", map[string]any{
		"masterPasswordHash":    c.PasswordHash(),
		"newEmail":              newEmail,
		"newMasterPasswordHash": testutil.MasterPasswordHash(mk, c.Password),
		"key":                   testutil.StretchMasterKey(mk).Encrypt(c.UserKey.Bytes()),
		"token":                 m.Args["token"],
	})
	if st != http.StatusBadRequest || msg != "No email change pending" {
		t.Fatalf("code from before the rotation: %d %q", st, msg)
	}
}

func TestVerifyEmailFlow(t *testing.T) {
	srv := testutil.NewServer(t, withMail)
	c := srv.NewUser("ivy@example.com")
	c.MustPostJSON("/api/accounts/verify-email", nil, nil)
	m, ok := srv.Mailer.Last("VerifyEmail", c.Email)
	if !ok {
		t.Fatal("no verify mail")
	}
	other := srv.NewUser("jack@example.com")
	// Token for user A cannot verify user B.
	if st := other.PostJSON("/api/accounts/verify-email-token", map[string]any{"userId": other.UserID, "token": m.Args["token"]}, nil); st != http.StatusBadRequest {
		t.Fatalf("cross-user verify: %d", st)
	}
	// A token of another kind (delete) is not accepted either.
	c.MustPostJSON("/api/accounts/delete-recover", map[string]any{"email": c.Email}, nil)
	del, _ := srv.Mailer.Last("DeleteAccount", c.Email)
	if st := c.PostJSON("/api/accounts/verify-email-token", map[string]any{"userId": c.UserID, "token": del.Args["token"]}, nil); st != http.StatusBadRequest {
		t.Fatalf("delete token used as verify token: %d", st)
	}
	c.MustPostJSON("/api/accounts/verify-email-token", map[string]any{"userId": c.UserID, "token": m.Args["token"]}, nil)
	var p map[string]any
	c.MustGetJSON("/api/accounts/profile", &p)
	if p["emailVerified"] != true {
		t.Fatal("not verified")
	}
}

func TestDeleteAccount(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("kate@example.com")
	if st := c.PostJSON("/api/accounts/delete", map[string]any{"masterPasswordHash": "wrong"}, nil); st != http.StatusBadRequest {
		t.Fatalf("delete with wrong password: %d", st)
	}
	if st := c.Delete("/api/accounts", map[string]any{"masterPasswordHash": c.PasswordHash()}); st != http.StatusOK {
		t.Fatalf("delete: %d", st)
	}
	if st := c.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Fatalf("deleted user's token works: %d", st)
	}
	if st, _ := c.Login(); st != http.StatusBadRequest {
		t.Fatalf("deleted user logs in: %d", st)
	}
	if devs, _ := srv.Deps.Store.ListDevices(t.Context(), c.UserID); len(devs) != 0 {
		t.Fatal("devices not cascaded")
	}
}

func TestDeleteRecoverFlow(t *testing.T) {
	srv := testutil.NewServer(t, withMail)
	c := srv.NewUser("leo@example.com")
	// Unknown emails get the same answer.
	c.MustPostJSON("/api/accounts/delete-recover", map[string]any{"email": "nobody@example.com"}, nil)
	c.MustPostJSON("/api/accounts/delete-recover", map[string]any{"email": c.Email}, nil)
	m, ok := srv.Mailer.Last("DeleteAccount", c.Email)
	if !ok {
		t.Fatal("no delete mail")
	}
	// The token expires.
	srv.Clock.Advance(srv.Config.EmailTokenLifetime + time.Minute)
	if st := c.PostJSON("/api/accounts/delete-recover-token", map[string]any{"userId": c.UserID, "token": m.Args["token"]}, nil); st != http.StatusBadRequest {
		t.Fatalf("expired delete token: %d", st)
	}
	srv.Clock.Advance(-srv.Config.EmailTokenLifetime - time.Minute)
	c.MustPostJSON("/api/accounts/delete-recover-token", map[string]any{"userId": c.UserID, "token": m.Args["token"]}, nil)
	if _, err := srv.Deps.Store.GetUser(t.Context(), c.UserID); err == nil {
		t.Fatal("user not deleted")
	}
}

func TestDeleteRecoverWithoutMail(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("mia@example.com")
	if st := c.PostJSON("/api/accounts/delete-recover", map[string]any{"email": c.Email}, nil); st != http.StatusBadRequest {
		t.Fatalf("delete-recover without mail: %d", st)
	}
}

func TestPasswordHint(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.ShowPasswordHint = true })
	c := srv.NewClient("nina@example.com")
	var tok string
	c.MustPostJSON("/identity/accounts/register/send-verification-email", map[string]any{"email": c.Email}, &tok)
	body := c.RegisterBody(tok)
	body["masterPasswordHint"] = "my cat"
	c.MustPostJSON("/identity/accounts/register/finish", body, nil)
	st, msg := c.ErrorMessage(http.MethodPost, "/api/accounts/password-hint", map[string]any{"email": c.Email})
	if st != http.StatusBadRequest || !strings.Contains(msg, "my cat") {
		t.Fatalf("hint: %d %q", st, msg)
	}

	// Default: hints are not shown without mail.
	srv2 := testutil.NewServer(t)
	c2 := srv2.NewUser("oscar@example.com")
	st, msg = c2.ErrorMessage(http.MethodPost, "/api/accounts/password-hint", map[string]any{"email": c2.Email})
	if st != http.StatusBadRequest || strings.Contains(msg, "hint is") {
		t.Fatalf("hint leaked: %d %q", st, msg)
	}
}

func TestAPIKeyRotation(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("pete@example.com")
	var k1, k2 map[string]any
	c.MustPostJSON("/api/accounts/api-key", map[string]any{"masterPasswordHash": c.PasswordHash()}, &k1)
	c.MustPostJSON("/api/accounts/rotate-api-key", map[string]any{"masterPasswordHash": c.PasswordHash()}, &k2)
	if k1["apiKey"] == k2["apiKey"] || k1["object"] != "apiKey" {
		t.Fatalf("keys %v %v", k1, k2)
	}
	if st := c.PostJSON("/api/accounts/api-key", map[string]any{"masterPasswordHash": "nope"}, nil); st != http.StatusBadRequest {
		t.Fatalf("api key without password: %d", st)
	}
}

func TestKnownDevice(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("quinn@example.com")
	anon := srv.NewClient("x@example.com")
	anon.ExtraHeaders.Set("X-Request-Email", base64.RawURLEncoding.EncodeToString([]byte(c.Email)))
	anon.ExtraHeaders.Set("X-Device-Identifier", c.DeviceID)
	var known bool
	anon.MustGetJSON("/api/devices/knowndevice", &known)
	if !known {
		t.Fatal("device unknown")
	}
	anon.ExtraHeaders.Set("X-Device-Identifier", "00000000-0000-4000-8000-000000000000")
	anon.MustGetJSON("/api/devices/knowndevice", &known)
	if known {
		t.Fatal("random device known")
	}
}

func TestVerifyPasswordAndTasks(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("rose@example.com")
	var pol map[string]any
	c.MustPostJSON("/api/accounts/verify-password", map[string]any{"masterPasswordHash": c.PasswordHash()}, &pol)
	if pol["object"] != "masterPasswordPolicy" {
		t.Fatalf("policy = %v", pol)
	}
	if st := c.PostJSON("/api/accounts/verify-password", map[string]any{"masterPasswordHash": "x"}, nil); st != http.StatusBadRequest {
		t.Fatalf("wrong password verified: %d", st)
	}
	var tasks map[string]any
	c.MustGetJSON("/api/tasks", &tasks)
	if tasks["object"] != "list" {
		t.Fatalf("tasks = %v", tasks)
	}
}

func changePassword(t *testing.T, c *testutil.Client, newPw string) {
	t.Helper()
	mk := testutil.MasterKey(newPw, c.Email, c.KDFIter)
	kdf := map[string]any{"kdfType": 0, "iterations": c.KDFIter}
	c.MustPostJSON("/api/accounts/password", map[string]any{
		"masterPasswordHash": c.PasswordHash(),
		"authenticationData": map[string]any{"salt": c.Email, "kdf": kdf,
			"masterPasswordAuthenticationHash": testutil.MasterPasswordHash(mk, newPw)},
		"unlockData": map[string]any{"salt": c.Email, "kdf": kdf,
			"masterKeyWrappedUserKey": testutil.StretchMasterKey(mk).Encrypt(c.UserKey.Bytes())},
	}, nil)
	c.Password, c.MasterKey, c.StretchedKey = newPw, mk, testutil.StretchMasterKey(mk)
}

// signalReader calls onRead on the first Read.
type signalReader struct {
	io.ReadCloser
	onRead func()
}

func (s *signalReader) Read(p []byte) (int, error) { s.onRead(); return s.ReadCloser.Read(p) }

// A request that loaded the user before a password change must not write the
// old stamp and hash back when it completes afterwards.
func TestStaleUserWriteRefused(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("stale@example.com")
	var stolen string

	// Store level: a snapshot taken before the change cannot be saved.
	snap, err := srv.Deps.Store.GetUser(t.Context(), c.UserID)
	if err != nil {
		t.Fatal(err)
	}
	changePassword(t, c, "second password here")
	snap.Name = "x"
	if err := srv.Deps.Store.UpdateUser(t.Context(), snap); !errors.Is(err, store.ErrStale) {
		t.Fatalf("stale update: %v", err)
	}

	// HTTP level: a profile update whose body is still in flight while the
	// password changes.
	c.MustLogin()
	stolen = c.AccessToken
	// A second listener on the same handler tells the test when the handler
	// has started reading the body: auth (which loads the user) has run by
	// then, so the password change below is guaranteed to come after the load.
	reading := make(chan struct{})
	var once sync.Once
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = &signalReader{ReadCloser: r.Body, onRead: func() { once.Do(func() { close(reading) }) }}
		srv.App.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(probe.Close)
	pr, pw := io.Pipe()
	req, _ := http.NewRequest(http.MethodPut, probe.URL+"/api/accounts/profile", pr)
	req.Header.Set("Authorization", "Bearer "+stolen)
	req.Header.Set("Content-Type", "application/json")
	done := make(chan int, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	pw.Write([]byte(`{"name":"`))
	select {
	case <-reading:
	case st := <-done:
		t.Fatalf("request answered %d before the handler read its body", st)
	case <-time.After(10 * time.Second):
		t.Fatal("handler never started reading the body")
	}
	changePassword(t, c, "third password here")
	pw.Write([]byte(`attacker"}`))
	pw.Close()
	// 409 is the stale-write refusal; a 401 would mean auth saw the new stamp
	// and the guarded write never ran.
	if st := <-done; st != http.StatusConflict {
		t.Fatalf("stale profile update = %d, want 409", st)
	}
	// The stolen token stays dead and only the newest password works.
	c2 := *c
	c2.AccessToken = stolen
	if st := c2.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Fatalf("stolen token revived: %d", st)
	}
	c.MustLogin()
	u, _ := srv.Deps.Store.GetUser(t.Context(), c.UserID)
	if u.Name == "attacker" {
		t.Fatal("stale name written")
	}
}
