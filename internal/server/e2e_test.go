package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// Whole-server scenarios across modules, through the HTTP API only (plus
// the admin panel), with the clients' real cryptography: everything the
// server stores is an EncString the test can decrypt only with the right key.

const adminPassword = "e2e-admin-token-0123456789"

func e2eConfig(c *config.Config) {
	c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com" // mail on; testutil records it
	c.AdminToken = crypto.HashArgon2idPHCWith(adminPassword, 19*1024, 1, 1)
}

// cipherBody builds a create/update body of cipher type typ whose every
// field is encrypted with k.
func cipherBody(k testutil.SymmetricKey, typ int, name string) map[string]any {
	b := map[string]any{"type": typ, "name": k.EncryptString(name), "notes": k.EncryptString("notes of " + name)}
	switch typ {
	case 1:
		b["login"] = map[string]any{"username": k.EncryptString("user"), "password": k.EncryptString("pw-" + name),
			"uris": []any{map[string]any{"uri": k.EncryptString("https://example.com/" + name), "match": nil}}}
	case 2:
		b["secureNote"] = map[string]any{"type": 0}
	case 3:
		b["card"] = map[string]any{"cardholderName": k.EncryptString("A. Holder"), "number": k.EncryptString("4111111111111111"),
			"brand": k.EncryptString("Visa"), "expMonth": k.EncryptString("12"), "expYear": k.EncryptString("2030"), "code": k.EncryptString("123")}
	case 4:
		b["identity"] = map[string]any{"firstName": k.EncryptString("Ada"), "lastName": k.EncryptString("Lovelace"),
			"email": k.EncryptString("ada@example.com")}
	case 5:
		b["sshKey"] = map[string]any{"privateKey": k.EncryptString("-----BEGIN OPENSSH PRIVATE KEY-----"),
			"publicKey": k.EncryptString("ssh-ed25519 AAAA"), "keyFingerprint": k.EncryptString("SHA256:abc")}
	}
	return b
}

func decrypt(t *testing.T, k testutil.SymmetricKey, enc any) string {
	t.Helper()
	s, ok := enc.(string)
	if !ok {
		t.Fatalf("not an EncString: %v", enc)
	}
	p, err := k.DecryptString(s)
	if err != nil {
		t.Fatalf("decrypt %q: %v", s, err)
	}
	return p
}

type syncResult struct {
	Profile struct {
		Organizations []map[string]any `json:"organizations"`
	} `json:"profile"`
	Folders        []map[string]any `json:"folders"`
	Ciphers        []map[string]any `json:"ciphers"`
	Collections    []map[string]any `json:"collections"`
	Sends          []map[string]any `json:"sends"`
	UserDecryption map[string]any   `json:"userDecryption"`
}

func syncOf(t *testing.T, c *testutil.Client) syncResult {
	t.Helper()
	var s syncResult
	c.MustGetJSON("/api/sync", &s)
	return s
}

func byID(list []map[string]any) map[string]map[string]any {
	m := map[string]map[string]any{}
	for _, x := range list {
		m[x["id"].(string)] = x
	}
	return m
}

// e2eOrg is an organization with its key and key pair.
type e2eOrg struct {
	ID  string
	Key testutil.SymmetricKey
	Pub string
}

func (o *e2eOrg) path(p string) string { return "/api/organizations/" + o.ID + p }

func createOrg(t *testing.T, owner *testutil.Client) *e2eOrg {
	t.Helper()
	k := testutil.NewSymmetricKey()
	wrapped, err := testutil.RSAEncrypt(owner.PublicKey, k.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	rk := testutil.NewRSAKey()
	var out map[string]any
	owner.MustPostJSON("/api/organizations", map[string]any{
		"name": "E2E Org", "billingEmail": owner.Email, "collectionName": k.EncryptString("Default"), "key": wrapped,
		"keys": map[string]any{"publicKey": testutil.PublicKeyB64(rk), "encryptedPrivateKey": k.Encrypt(testutil.PrivateKeyDER(rk))},
	}, &out)
	return &e2eOrg{ID: out["id"].(string), Key: k, Pub: testutil.PublicKeyB64(rk)}
}

// join invites u into o with the mailed token, accepts and confirms, and
// returns the membership id.
func join(t *testing.T, srv *testutil.Server, owner *testutil.Client, o *e2eOrg, u *testutil.Client) string {
	t.Helper()
	owner.MustPostJSON(o.path("/users/invite"), map[string]any{"emails": []string{u.Email}, "type": 2,
		"collections": []any{}, "groups": []any{}}, nil)
	m, ok := srv.Mailer.Last("OrgInvite", u.Email)
	if !ok {
		t.Fatal("no invite mail")
	}
	var users struct{ Data []map[string]any }
	owner.MustGetJSON(o.path("/users"), &users)
	id := ""
	for _, x := range users.Data {
		if x["email"] == u.Email {
			id = x["id"].(string)
		}
	}
	if id == "" {
		t.Fatalf("member not listed: %v", users.Data)
	}
	u.MustPostJSON(o.path("/users/"+id+"/accept"), map[string]any{"token": m.Args["token"]}, nil)
	key, err := testutil.RSAEncrypt(u.PublicKey, o.Key.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	owner.MustPostJSON(o.path("/users/"+id+"/confirm"), map[string]any{"key": key}, nil)
	return id
}

// enableTOTP turns on the authenticator for c and returns its key.
func enableTOTP(t *testing.T, srv *testutil.Server, c *testutil.Client) string {
	t.Helper()
	var got struct {
		Authenticator         struct{ Key string }
		UserVerificationToken string
	}
	c.MustPostJSON("/api/two-factor/get-authenticator", map[string]any{"masterPasswordHash": c.PasswordHash()}, &got)
	c.MustPutJSON("/api/two-factor/authenticator", map[string]any{"key": got.Authenticator.Key,
		"token": testutil.TOTP(got.Authenticator.Key, srv.Clock.Now()), "userVerificationToken": got.UserVerificationToken}, nil)
	return got.Authenticator.Key
}

// loginTOTP logs c in with the authenticator code (a fresh time step, codes
// are single-use).
func loginTOTP(t *testing.T, srv *testutil.Server, c *testutil.Client, key string) {
	t.Helper()
	srv.Clock.Advance(31 * time.Second)
	f := c.LoginForm()
	f.Set("twoFactorProvider", "0")
	f.Set("twoFactorToken", testutil.TOTP(key, srv.Clock.Now()))
	st, out := c.Token(f)
	if st != http.StatusOK {
		t.Fatalf("2FA login: %d %v", st, out)
	}
	c.AccessToken, c.RefreshToken = out["access_token"].(string), out["refresh_token"].(string)
}

// hub opens the notifications websocket for token and does the SignalR handshake.
func hub(t *testing.T, srv *testutil.Server, token string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/notifications/hub?access_token="+url.QueryEscape(token), nil)
	if err != nil {
		t.Fatalf("dial hub: %v", err)
	}
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	if err := ws.Write(ctx, websocket.MessageText, []byte(`{"protocol":"messagepack","version":1}`+"\x1e")); err != nil {
		t.Fatal(err)
	}
	if _, b, err := ws.Read(ctx); err != nil || string(b) != "{}\x1e" {
		t.Fatalf("hub handshake: %q %v", b, err)
	}
	t.Cleanup(func() { ws.CloseNow() })
	return ws
}

// waitFrame reads frames until one contains needle (msgpack keeps strings
// as raw bytes) or the connection ends.
func waitFrame(t *testing.T, ws *websocket.Conn, needle string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		_, b, err := ws.Read(ctx)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte(needle)) {
			return nil
		}
	}
}

// adminDeauth signs in to the admin panel and deauthorizes userID.
func adminDeauth(t *testing.T, srv *testutil.Server, userID string) {
	t.Helper()
	jar := map[string]string{}
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(method, path string, form url.Values) (int, string) {
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequest(method, srv.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for k, v := range jar {
			req.AddCookie(&http.Cookie{Name: k, Value: v})
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		for _, c := range resp.Cookies() {
			jar[c.Name] = c.Value
		}
		return resp.StatusCode, string(b)
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	_, page := do("GET", "/admin", nil)
	m := csrf.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no admin login form")
	}
	if st, _ := do("POST", "/admin", url.Values{"csrf": {m[1]}, "token": {adminPassword}}); st != http.StatusSeeOther {
		t.Fatalf("admin login: %d", st)
	}
	_, page = do("GET", "/admin/users/overview", nil)
	if m = csrf.FindStringSubmatch(page); m == nil {
		t.Fatal("no csrf on admin users page")
	}
	if st, _ := do("POST", "/admin/users/"+userID+"/deauth", url.Values{"csrf": {m[1]}}); st != http.StatusOK {
		t.Fatalf("admin deauth: %d", st)
	}
}

func TestEndToEnd(t *testing.T) {
	srv := testutil.NewServer(t, e2eConfig)
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")

	// ---- personal vault: a folder and one cipher of every type ----
	var folder map[string]any
	alice.MustPostJSON("/api/folders", map[string]any{"name": alice.UserKey.EncryptString("Work")}, &folder)
	names := map[int]string{1: "login", 2: "note", 3: "card", 4: "identity", 5: "ssh"}
	ids := map[int]string{}
	for typ := 1; typ <= 5; typ++ {
		b := cipherBody(alice.UserKey, typ, names[typ])
		b["folderId"] = folder["id"]
		var out map[string]any
		alice.MustPostJSON("/api/ciphers", b, &out)
		ids[typ] = out["id"].(string)
	}
	if st := bob.GetJSON("/api/ciphers/"+ids[1], nil); st != http.StatusNotFound {
		t.Fatalf("bob reads alice's cipher: %d", st)
	}

	// ---- attachment upload and download ----
	fileKey := testutil.NewSymmetricKey()
	fileData := []byte(fileKey.EncryptString("attachment content")) // the clients upload encrypted bytes
	attID := alice.UploadAttachment(ids[1], alice.UserKey, "a.txt", fileData)
	var att map[string]any
	alice.MustGetJSON("/api/ciphers/"+ids[1]+"/attachment/"+attID, &att)
	if st, b := srv.Download(att["url"].(string)); st != http.StatusOK || !bytes.Equal(b, fileData) {
		t.Fatalf("attachment download: %d", st)
	}
	if st := bob.GetJSON("/api/ciphers/"+ids[1]+"/attachment/"+attID, nil); st/100 == 2 {
		t.Fatalf("bob gets alice's attachment: %d", st)
	}

	// ---- sync shows everything, decryptable ----
	s := syncOf(t, alice)
	if len(s.Folders) != 1 || decrypt(t, alice.UserKey, s.Folders[0]["name"]) != "Work" {
		t.Fatalf("sync folders: %v", s.Folders)
	}
	cs := byID(s.Ciphers)
	for typ, id := range ids {
		c, ok := cs[id]
		if !ok || c["type"] != float64(typ) || c["folderId"] != folder["id"] {
			t.Fatalf("sync cipher %d: %v", typ, c)
		}
		if decrypt(t, alice.UserKey, c["name"]) != names[typ] {
			t.Fatalf("cipher %d name", typ)
		}
	}
	if atts, _ := cs[ids[1]]["attachments"].([]any); len(atts) != 1 {
		t.Fatalf("sync attachments: %v", cs[ids[1]]["attachments"])
	}
	if decrypt(t, alice.UserKey, cs[ids[1]]["login"].(map[string]any)["password"]) != "pw-login" {
		t.Fatal("login password")
	}

	// ---- organization: invite, accept, confirm, collection, share ----
	o := createOrg(t, alice)
	bobMember := join(t, srv, alice, o, bob)
	var col map[string]any
	alice.MustPostJSON(o.path("/collections"), map[string]any{"name": o.Key.EncryptString("Shared"), "groups": []any{},
		"users": []any{map[string]any{"id": bobMember, "readOnly": true, "hidePasswords": false, "manage": false}}}, &col)
	share := cipherBody(o.Key, 1, "shared login")
	share["organizationId"] = o.ID
	alice.MustPutJSON("/api/ciphers/"+ids[1]+"/share", map[string]any{"cipher": share, "collectionIds": []string{col["id"].(string)}}, nil)

	bs := syncOf(t, bob)
	if len(bs.Profile.Organizations) != 1 {
		t.Fatalf("bob's organizations: %v", bs.Profile.Organizations)
	}
	raw, err := testutil.RSADecrypt(bob.RSA, bs.Profile.Organizations[0]["key"].(string))
	if err != nil {
		t.Fatal(err)
	}
	bobOrgKey := testutil.SymmetricKeyFromBytes(raw)
	shared, ok := byID(bs.Ciphers)[ids[1]]
	if !ok || len(bs.Ciphers) != 1 {
		t.Fatalf("bob's ciphers: %v", bs.Ciphers)
	}
	if shared["organizationId"] != o.ID || shared["edit"] != false || shared["viewPassword"] != true {
		t.Fatalf("shared cipher permissions: %v", shared)
	}
	if decrypt(t, bobOrgKey, shared["name"]) != "shared login" {
		t.Fatal("bob cannot decrypt the shared cipher")
	}
	if colIDs, _ := shared["collectionIds"].([]any); len(colIDs) != 1 || colIDs[0] != col["id"] {
		t.Fatalf("collectionIds: %v", shared["collectionIds"])
	}
	upd := cipherBody(bobOrgKey, 1, "bob was here")
	upd["organizationId"] = o.ID
	if st := bob.PutJSON("/api/ciphers/"+ids[1], upd, nil); st/100 == 2 {
		t.Fatalf("read-only member edited the cipher: %d", st)
	}
	if st := bob.GetJSON("/api/ciphers/"+ids[2], nil); st != http.StatusNotFound {
		t.Fatalf("bob reads alice's personal cipher: %d", st)
	}

	// ---- websocket: bob is told about the change of the shared cipher ----
	ws := hub(t, srv, bob.AccessToken)
	upd = cipherBody(o.Key, 1, "shared login v2")
	upd["organizationId"] = o.ID
	upd["collectionIds"] = []string{col["id"].(string)}
	alice.MustPutJSON("/api/ciphers/"+ids[1], upd, nil)
	if err := waitFrame(t, ws, ids[1]); err != nil {
		t.Fatalf("no cipher update push: %v", err)
	}

	// ---- 2FA: TOTP is required from now on ----
	totpKey := enableTOTP(t, srv, alice)
	if st, out := alice.Login(); st != http.StatusBadRequest || out["TwoFactorProviders"] == nil {
		t.Fatalf("login without 2FA: %d %v", st, out)
	}
	loginTOTP(t, srv, alice, totpKey)

	// ---- send: created by alice, read anonymously with the link key ----
	material := make([]byte, 16)
	if _, err := rand.Read(material); err != nil {
		t.Fatal(err)
	}
	sk := testutil.SendKey(material)
	var send map[string]any
	alice.MustPostJSON("/api/sends", map[string]any{"type": 0, "key": alice.UserKey.Encrypt(material),
		"name": sk.EncryptString("hello"), "text": map[string]any{"text": sk.EncryptString("the secret"), "hidden": false},
		"deletionDate": srv.Clock.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339), "disabled": false}, &send)
	anon := srv.NewClient("anonymous@example.com")
	var got map[string]any
	if st := anon.PostJSON("/api/sends/access/"+send["accessId"].(string), map[string]any{}, &got); st != http.StatusOK {
		t.Fatalf("anonymous send access: %d", st)
	}
	if decrypt(t, sk, got["text"].(map[string]any)["text"]) != "the secret" {
		t.Fatal("send text")
	}

	// ---- key rotation: personal data re-encrypted, old sessions dead ----
	newKey := testutil.NewSymmetricKey()
	var rotCiphers []any
	for typ := 2; typ <= 5; typ++ { // the login cipher now belongs to the org
		b := cipherBody(newKey, typ, "rotated "+names[typ])
		b["id"], b["folderId"] = ids[typ], folder["id"]
		rotCiphers = append(rotCiphers, b)
	}
	rot := map[string]any{
		"oldMasterKeyAuthenticationHash": alice.PasswordHash(),
		"accountUnlockData": map[string]any{
			"masterPasswordUnlockData": map[string]any{"kdfType": 0, "iterations": alice.KDFIter, "email": alice.Email,
				"masterKeyAuthenticationHash": alice.PasswordHash(), "masterKeyEncryptedUserKey": alice.StretchedKey.Encrypt(newKey.Bytes())},
			"emergencyAccessUnlockData": []any{}, "organizationAccountRecoveryUnlockData": []any{},
			"passkeyUnlockData": []any{}, "deviceKeyUnlockData": []any{},
		},
		"accountKeys": map[string]any{"userKeyEncryptedAccountPrivateKey": newKey.Encrypt(testutil.PrivateKeyDER(alice.RSA)),
			"accountPublicKey": alice.PublicKey},
		"accountData": map[string]any{
			"ciphers": rotCiphers,
			"folders": []any{map[string]any{"id": folder["id"], "name": newKey.EncryptString("Work")}},
			"sends":   []any{map[string]any{"id": send["id"], "key": newKey.Encrypt(material)}},
		},
	}
	aliceWS := hub(t, srv, alice.AccessToken)
	if st, msg := alice.ErrorMessage("POST", "/api/accounts/key-management/rotate-user-account-keys", rot); st/100 != 2 {
		t.Fatalf("rotation: %d %s", st, msg)
	}
	if st := alice.GetJSON("/api/sync", nil); st != http.StatusUnauthorized {
		t.Fatalf("access token survived the rotation: %d", st)
	}
	if st, _ := alice.Refresh(); st == http.StatusOK {
		t.Fatal("refresh token survived the rotation")
	}
	_ = aliceWS // the rotating device itself is spared the logout push
	alice.UserKey = newKey
	loginTOTP(t, srv, alice, totpKey)
	s = syncOf(t, alice)
	cs = byID(s.Ciphers)
	for typ := 2; typ <= 5; typ++ {
		if decrypt(t, newKey, cs[ids[typ]]["name"]) != "rotated "+names[typ] {
			t.Fatalf("rotated cipher %d", typ)
		}
	}
	if decrypt(t, o.Key, cs[ids[1]]["name"]) != "shared login v2" {
		t.Fatal("org cipher changed by the rotation")
	}
	if decrypt(t, newKey, s.Folders[0]["name"]) != "Work" {
		t.Fatal("folder after rotation")
	}
	if len(s.Sends) != 1 {
		t.Fatalf("sends after rotation: %v", s.Sends)
	}
	if m, err := newKey.Decrypt(s.Sends[0]["key"].(string)); err != nil || !bytes.Equal(m, material) {
		t.Fatalf("send key after rotation: %v", err)
	}

	// ---- admin deauth kills bob's sessions and his websocket ----
	adminDeauth(t, srv, bob.UserID)
	if st := bob.GetJSON("/api/sync", nil); st != http.StatusUnauthorized {
		t.Fatalf("bob's token survived the admin deauth: %d", st)
	}
	if st, _ := bob.Refresh(); st == http.StatusOK {
		t.Fatal("bob's refresh token survived the admin deauth")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		if _, _, err := ws.Read(ctx); err != nil {
			if ctx.Err() != nil {
				t.Fatal("bob's websocket still open after deauth")
			}
			break
		}
	}
	bob.MustLogin()
}

// TestKeyRotationEverything rotates the user key of an account that has
// every kind of key-wrapped data: ciphers, folders, a send, an emergency
// access grant, an account recovery enrolment and a passkey with PRF unlock.
func TestKeyRotationEverything(t *testing.T) {
	srv := testutil.NewServer(t, e2eConfig)
	ctx := t.Context()
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")

	var folder map[string]any
	alice.MustPostJSON("/api/folders", map[string]any{"name": alice.UserKey.EncryptString("F")}, &folder)
	var c1, c2 map[string]any
	alice.MustPostJSON("/api/ciphers", cipherBody(alice.UserKey, 1, "one"), &c1)
	alice.MustPostJSON("/api/ciphers", cipherBody(alice.UserKey, 2, "two"), &c2)
	// A cipher-key protected item: the cipher key is wrapped with the user key.
	ck := testutil.NewSymmetricKey()
	c3body := cipherBody(ck, 2, "three")
	c3body["key"] = alice.UserKey.Encrypt(ck.Bytes())
	var c3 map[string]any
	alice.MustPostJSON("/api/ciphers", c3body, &c3)

	material := make([]byte, 16)
	if _, err := rand.Read(material); err != nil {
		t.Fatal(err)
	}
	var send map[string]any
	alice.MustPostJSON("/api/sends", map[string]any{"type": 0, "key": alice.UserKey.Encrypt(material),
		"name": testutil.SendKey(material).EncryptString("s"), "text": map[string]any{"text": testutil.SendKey(material).EncryptString("t")},
		"deletionDate": srv.Clock.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}, &send)

	// Emergency access: bob is a confirmed grantee holding alice's user key.
	alice.MustPostJSON("/api/emergency-access/invite", map[string]any{"email": bob.Email, "type": 1, "waitTimeDays": 1}, nil)
	inv, ok := srv.Mailer.Last("EmergencyInvite", bob.Email)
	if !ok {
		t.Fatal("no emergency invite")
	}
	eaID := inv.Args["emergencyID"].(string)
	bob.MustPostJSON("/api/emergency-access/"+eaID+"/accept", map[string]any{"token": inv.Args["token"]}, nil)
	eaKey, err := testutil.RSAEncrypt(bob.PublicKey, alice.UserKey.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	alice.MustPostJSON("/api/emergency-access/"+eaID+"/confirm", map[string]any{"key": eaKey}, nil)

	// Account recovery: alice is enrolled in bob's organization.
	o := createOrg(t, bob)
	join(t, srv, bob, o, alice)
	bob.MustPutJSON(o.path("/policies/3"), map[string]any{"enabled": true}, nil)
	bob.MustPutJSON(o.path("/policies/8"), map[string]any{"enabled": true, "data": map[string]any{"autoEnrollEnabled": false}}, nil)
	rk, err := testutil.RSAEncrypt(o.Pub, alice.UserKey.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	alice.MustPutJSON(o.path("/users/"+alice.UserID+"/reset-password-enrollment"),
		map[string]any{"resetPasswordKey": rk, "masterPasswordHash": alice.PasswordHash()}, nil)

	// A passkey with PRF unlock (set up like a client after registration).
	prfKey := testutil.NewSymmetricKey()
	prfRSA := testutil.NewRSAKey()
	prfPub := testutil.PublicKeyB64(prfRSA)
	pkUserKey, err := testutil.RSAEncrypt(prfPub, alice.UserKey.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&prfRSA.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pk := &model.WebAuthnCredential{ID: crypto.NewUUID(), UserID: alice.UserID, Name: "key", CredentialID: "cred-1",
		Credential: "{}", SupportsPRF: true, CreatedAt: srv.Clock.Now(), UpdatedAt: srv.Clock.Now()}
	if err := srv.Deps.Store.CreateWebAuthnCredential(ctx, pk); err != nil {
		t.Fatal(err)
	}
	if err := srv.Deps.Store.SetWebAuthnPRFKeys(ctx, pk.ID, alice.UserID, pkUserKey, alice.UserKey.Encrypt(pubDER),
		prfKey.Encrypt(testutil.PrivateKeyDER(prfRSA)), srv.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	s := syncOf(t, alice)
	prf, _ := s.UserDecryption["webAuthnPrfOptions"].([]any)
	if len(prf) != 1 || prf[0].(map[string]any)["credentialId"] != "cred-1" {
		t.Fatalf("sync webAuthnPrfOptions: %v", s.UserDecryption)
	}
	var rd map[string]any
	alice.MustGetJSON("/api/accounts/key-management/key-rotation-data", &rd)
	if l, _ := rd["passkeyKeyData"].([]any); len(l) != 1 {
		t.Fatalf("rotation data passkeys: %v", rd)
	}
	other := srv.NewClient(alice.Email) // a second session of alice
	other.Password, other.MasterKey, other.StretchedKey = alice.Password, alice.MasterKey, alice.StretchedKey
	other.MustLogin()

	newKey := testutil.NewSymmetricKey()
	newEA, _ := testutil.RSAEncrypt(bob.PublicKey, newKey.Bytes())
	newRK, _ := testutil.RSAEncrypt(o.Pub, newKey.Bytes())
	newPK, _ := testutil.RSAEncrypt(prfPub, newKey.Bytes())
	newCK := testutil.NewSymmetricKey()
	c3rot := cipherBody(newCK, 2, "three")
	c3rot["id"], c3rot["key"] = c3["id"], newKey.Encrypt(newCK.Bytes())
	c1rot, c2rot := cipherBody(newKey, 1, "one"), cipherBody(newKey, 2, "two")
	c1rot["id"], c2rot["id"] = c1["id"], c2["id"]
	body := func(ea, recovery, passkeys []any) map[string]any {
		return map[string]any{
			"oldMasterKeyAuthenticationHash": alice.PasswordHash(),
			"accountUnlockData": map[string]any{
				"masterPasswordUnlockData": map[string]any{"kdfType": 0, "iterations": alice.KDFIter, "email": alice.Email,
					"masterKeyAuthenticationHash": alice.PasswordHash(), "masterKeyEncryptedUserKey": alice.StretchedKey.Encrypt(newKey.Bytes())},
				"emergencyAccessUnlockData": ea, "organizationAccountRecoveryUnlockData": recovery,
				"passkeyUnlockData": passkeys, "deviceKeyUnlockData": []any{},
			},
			"accountKeys": map[string]any{"userKeyEncryptedAccountPrivateKey": newKey.Encrypt(testutil.PrivateKeyDER(alice.RSA)),
				"accountPublicKey": alice.PublicKey},
			"accountData": map[string]any{
				"ciphers": []any{c1rot, c2rot, c3rot},
				"folders": []any{map[string]any{"id": folder["id"], "name": newKey.EncryptString("F")}},
				"sends":   []any{map[string]any{"id": send["id"], "key": newKey.Encrypt(material)}},
			},
		}
	}
	ea := []any{map[string]any{"id": eaID, "type": 1, "waitTimeDays": 1, "keyEncrypted": newEA}}
	rec := []any{map[string]any{"organizationId": o.ID, "resetPasswordKey": newRK}}
	pks := []any{map[string]any{"id": pk.ID, "encryptedUserKey": newPK, "encryptedPublicKey": newKey.Encrypt(pubDER)}}
	path := "/api/accounts/key-management/rotate-user-account-keys"
	// Leaving out any wrapped key is refused and changes nothing.
	for name, b := range map[string]map[string]any{
		"no emergency key": body([]any{}, rec, pks), "no recovery key": body(ea, []any{}, pks), "no passkey": body(ea, rec, []any{}),
	} {
		if st := alice.PostJSON(path, b, nil); st != http.StatusBadRequest {
			t.Fatalf("%s: %d", name, st)
		}
	}
	if st := alice.GetJSON("/api/sync", nil); st != http.StatusOK {
		t.Fatalf("refused rotation logged out: %d", st)
	}
	before := srv.LogoutPushes(alice.UserID)
	if st, msg := alice.ErrorMessage("POST", path, body(ea, rec, pks)); st/100 != 2 {
		t.Fatalf("rotation: %d %s", st, msg)
	}
	srv.RequireLogoutPush(t, alice.UserID, before)
	for _, c := range []*testutil.Client{alice, other} {
		if st := c.GetJSON("/api/sync", nil); st != http.StatusUnauthorized {
			t.Fatalf("old access token works: %d", st)
		}
		if st, _ := c.Refresh(); st == http.StatusOK {
			t.Fatal("old refresh token works")
		}
	}
	alice.UserKey = newKey
	alice.MustLogin() // verifies the returned Key decrypts to newKey

	s = syncOf(t, alice)
	cs := byID(s.Ciphers)
	if decrypt(t, newKey, cs[c1["id"].(string)]["name"]) != "one" || decrypt(t, newKey, cs[c2["id"].(string)]["name"]) != "two" {
		t.Fatal("ciphers after rotation")
	}
	k3, err := newKey.Decrypt(cs[c3["id"].(string)]["key"].(string))
	if err != nil || decrypt(t, testutil.SymmetricKeyFromBytes(k3), cs[c3["id"].(string)]["name"]) != "three" {
		t.Fatalf("cipher key after rotation: %v", err)
	}
	if decrypt(t, newKey, s.Folders[0]["name"]) != "F" {
		t.Fatal("folder after rotation")
	}
	if m, err := newKey.Decrypt(s.Sends[0]["key"].(string)); err != nil || !bytes.Equal(m, material) {
		t.Fatal("send after rotation")
	}
	var pd struct {
		PrivateKey string `json:"privateKey"`
	}
	alice.MustGetJSON("/api/accounts/keys", &pd)
	if b, err := newKey.Decrypt(pd.PrivateKey); err != nil || !bytes.Equal(b, testutil.PrivateKeyDER(alice.RSA)) {
		t.Fatalf("private key after rotation: %v", err)
	}
	e, err := srv.Deps.Store.GetEmergencyAccessForGrantor(ctx, eaID, alice.UserID)
	if err != nil || e.KeyEncrypted == nil {
		t.Fatalf("emergency access: %v", err)
	}
	if b, err := testutil.RSADecrypt(bob.RSA, *e.KeyEncrypted); err != nil || !bytes.Equal(b, newKey.Bytes()) {
		t.Fatal("emergency key after rotation")
	}
	var det map[string]any
	bob.MustGetJSON(o.path("/users/"+memberIDOf(t, srv, o, alice)+"/reset-password-details"), &det)
	if det["resetPasswordKey"] != newRK {
		t.Fatalf("recovery key after rotation: %v", det["resetPasswordKey"])
	}
	s = syncOf(t, alice)
	prf, _ = s.UserDecryption["webAuthnPrfOptions"].([]any)
	if len(prf) != 1 {
		t.Fatalf("passkey after rotation: %v", s.UserDecryption)
	}
	opt := prf[0].(map[string]any)
	// The passkey's PRF key pair unwraps the NEW user key.
	if b, err := testutil.RSADecrypt(prfRSA, opt["encryptedUserKey"].(string)); err != nil || !bytes.Equal(b, newKey.Bytes()) {
		t.Fatal("passkey user key after rotation")
	}
}

func memberIDOf(t *testing.T, srv *testutil.Server, o *e2eOrg, c *testutil.Client) string {
	t.Helper()
	m, err := srv.Deps.Store.GetMembershipByUser(t.Context(), c.UserID, o.ID)
	if err != nil {
		t.Fatal(err)
	}
	return m.ID
}
