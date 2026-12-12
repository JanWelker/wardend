package twofactor_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

func newKey(t *testing.T, srv *testutil.Server) *softKey {
	t.Helper()
	return newSoftKey(t, srv.Config.DomainOrigin, srv.Config.DomainURL.Hostname())
}

func getWebAuthnToken(t *testing.T, c *testutil.Client) string {
	t.Helper()
	var got struct{ UserVerificationToken string }
	c.MustPostJSON("/api/two-factor/get-webauthn", pw(c), &got)
	return got.UserVerificationToken
}

func registerSecurityKey(t *testing.T, srv *testutil.Server, c *testutil.Client, id int) *softKey {
	t.Helper()
	tok := getWebAuthnToken(t, c)
	var ch struct{ Options map[string]any }
	c.MustPostJSON("/api/two-factor/get-webauthn-challenge", map[string]any{"userVerificationToken": tok}, &ch)
	if ch.Options["challenge"] == nil || ch.Options["rp"] == nil {
		t.Fatalf("challenge options: %v", ch.Options)
	}
	k := newKey(t, srv)
	var res struct {
		WebAuthn struct {
			Enabled bool
			Keys    []map[string]any
		}
	}
	c.MustPutJSON("/api/two-factor/webauthn", map[string]any{
		"id": id, "name": "key", "deviceResponse": k.attest(ch.Options), "userVerificationToken": tok,
	}, &res)
	if !res.WebAuthn.Enabled {
		t.Fatalf("activate: %+v", res)
	}
	return k
}

func webAuthnPrompt(t *testing.T, c *testutil.Client) map[string]any {
	t.Helper()
	st, out := c.Login()
	p2, _ := out["TwoFactorProviders2"].(map[string]any)
	opts, _ := p2["7"].(map[string]any)
	if st != http.StatusBadRequest || opts == nil {
		t.Fatalf("webauthn prompt: %d %v", st, out)
	}
	return opts
}

func TestWebAuthn2FA(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	key := registerSecurityKey(t, srv, alice, 1)

	opts := webAuthnPrompt(t, alice)
	if allow, _ := opts["allowCredentials"].([]any); len(allow) != 1 {
		t.Fatalf("allowCredentials: %v", opts)
	}
	assertion := mustJSON(t, key.assert(opts))
	if st, out := loginWith(alice, twoFA(7, assertion)); st != http.StatusOK {
		t.Fatalf("webauthn login: %d %v", st, out)
	}
	// The challenge is single use.
	if st, _ := loginWith(alice, twoFA(7, assertion)); st != http.StatusBadRequest {
		t.Fatalf("assertion replayed: %d", st)
	}
	// A signature counter that does not increase is refused.
	opts = webAuthnPrompt(t, alice)
	if st, _ := loginWith(alice, twoFA(7, mustJSON(t, key.assertWith(opts, key.counter)))); st != http.StatusBadRequest {
		t.Fatalf("stale counter accepted: %d", st)
	}
	// Another key (not registered) is refused.
	opts = webAuthnPrompt(t, alice)
	if st, _ := loginWith(alice, twoFA(7, mustJSON(t, newKey(t, srv).assert(opts)))); st != http.StatusBadRequest {
		t.Fatalf("foreign key accepted: %d", st)
	}
	// Bob's challenge cannot be answered with Alice's key, and Bob's token
	// cannot delete Alice's key.
	bobKey := registerSecurityKey(t, srv, bob, 1)
	bobOpts := webAuthnPrompt(t, bob)
	if st, _ := loginWith(bob, twoFA(7, mustJSON(t, key.assert(bobOpts)))); st != http.StatusBadRequest {
		t.Fatalf("alice's key logged bob in: %d", st)
	}
	_ = bobKey
	bobTok := getWebAuthnToken(t, bob)
	if st := alice.Delete("/api/two-factor/webauthn", map[string]any{"id": 1, "userVerificationToken": bobTok}); st != http.StatusBadRequest {
		t.Fatalf("bob's token used by alice: %d", st)
	}

	// Delete the key; 2FA is off afterwards.
	tok := getWebAuthnToken(t, alice)
	var res struct{ WebAuthn struct{ Enabled bool } }
	if st := alice.JSON(http.MethodDelete, "/api/two-factor/webauthn", map[string]any{"id": 1, "userVerificationToken": tok}, &res); st != http.StatusOK || res.WebAuthn.Enabled {
		t.Fatalf("delete: %d %+v", st, res)
	}
	if st, _ := alice.Login(); st != http.StatusOK {
		t.Fatalf("login after delete: %d", st)
	}
	// Bob still has his key.
	if st, _ := bob.Login(); st != http.StatusBadRequest {
		t.Fatalf("bob lost 2FA: %d", st)
	}
}

func TestWebAuthnStaleVerificationToken(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	tok := getWebAuthnToken(t, alice) // minted with no keys
	registerSecurityKey(t, srv, alice, 1)
	// The key list changed, so the old token is refused.
	if st := alice.PostJSON("/api/two-factor/get-webauthn-challenge", map[string]any{"userVerificationToken": tok}, nil); st != http.StatusBadRequest {
		t.Fatalf("stale token accepted: %d", st)
	}
	// Activation without a pending challenge fails.
	tok = getWebAuthnToken(t, alice)
	k := newKey(t, srv)
	body := map[string]any{"id": 2, "name": "k2", "deviceResponse": k.attest(map[string]any{"challenge": "AAAAAAAAAAAAAAAAAAAAAA"}), "userVerificationToken": tok}
	if st := alice.PutJSON("/api/two-factor/webauthn", body, nil); st != http.StatusBadRequest {
		t.Fatalf("activation without challenge: %d", st)
	}
}

// ---- passkeys ----

func registerPasskey(t *testing.T, srv *testutil.Server, c *testutil.Client, name string) (key *softKey, resp map[string]any) {
	t.Helper()
	var opt struct {
		Options map[string]any
		Token   string
		Object  string
	}
	c.MustPostJSON("/api/webauthn/attestation-options", pw(c), &opt)
	if opt.Object != "webauthnCredentialCreateOptions" || opt.Token == "" {
		t.Fatalf("attestation-options: %+v", opt)
	}
	k := newKey(t, srv)
	var created map[string]any
	c.MustPostJSON("/api/webauthn", map[string]any{
		"deviceResponse": k.attest(opt.Options), "name": name, "token": opt.Token, "supportsPrf": true,
		"encryptedUserKey": testutil.EncRSA, "encryptedPublicKey": testutil.EncSym, "encryptedPrivateKey": testutil.EncSym,
	}, &created)
	if created["object"] != "webauthnCredential" || created["prfStatus"] != float64(0) {
		t.Fatalf("create: %v", created)
	}
	return k, created
}

func passkeyLogin(t *testing.T, srv *testutil.Server, c *testutil.Client, k *softKey) (status int, body map[string]any) {
	t.Helper()
	var opt struct {
		Options map[string]any
		Token   string
	}
	anon := srv.NewClient("anon@example.com")
	anon.MustGetJSON("/identity/accounts/webauthn/assertion-options", &opt)
	return c.Token(url.Values{
		"grant_type": {"webauthn"}, "client_id": {"web"}, "scope": {"api offline_access"},
		"token": {opt.Token}, "deviceResponse": {mustJSON(t, k.assert(opt.Options))},
		"deviceIdentifier": {c.DeviceID}, "deviceName": {"test"}, "deviceType": {"9"},
	})
}

func TestPasskeyLogin(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	k, created := registerPasskey(t, srv, alice, "my passkey")

	st, out := passkeyLogin(t, srv, alice, k)
	if st != http.StatusOK || out["access_token"] == nil {
		t.Fatalf("passkey login: %d %v", st, out)
	}
	udo, _ := out["UserDecryptionOptions"].(map[string]any)
	prf, _ := udo["WebAuthnPrfOption"].(map[string]any)
	if prf == nil || prf["EncryptedUserKey"] != testutil.EncRSA {
		t.Fatalf("prf option: %v", udo)
	}
	alice.AccessToken = out["access_token"].(string)
	var list struct{ Data []map[string]any }
	alice.MustGetJSON("/api/webauthn", &list)
	if len(list.Data) != 1 || list.Data[0]["id"] != created["id"] || list.Data[0]["name"] != "my passkey" {
		t.Fatalf("list: %v", list.Data)
	}

	// The same assertion (token + response) cannot be replayed.
	var opt struct {
		Options map[string]any
		Token   string
	}
	alice.MustGetJSON("/identity/accounts/webauthn/assertion-options", &opt)
	form := url.Values{
		"grant_type": {"webauthn"}, "client_id": {"web"}, "scope": {"api offline_access"},
		"token": {opt.Token}, "deviceResponse": {mustJSON(t, k.assert(opt.Options))},
		"deviceIdentifier": {alice.DeviceID}, "deviceName": {"test"}, "deviceType": {"9"},
	}
	if st, out := alice.Token(form); st != http.StatusOK {
		t.Fatalf("login: %d %v", st, out)
	}
	if st, _ := alice.Token(form); st != http.StatusBadRequest {
		t.Fatalf("replayed passkey assertion accepted: %d", st)
	}
	// A key that is not registered fails.
	if st, _ := passkeyLogin(t, srv, alice, newKey(t, srv)); st != http.StatusBadRequest {
		t.Fatalf("unknown passkey accepted: %d", st)
	}
	// Garbage token / response.
	form.Set("token", "x")
	if st, _ := alice.Token(form); st != http.StatusBadRequest {
		t.Fatalf("bad token: %d", st)
	}
}

func TestPasskeyCrossUser(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	_, created := registerPasskey(t, srv, alice, "alice key")
	id := created["id"].(string)

	var list struct{ Data []any }
	bob.MustGetJSON("/api/webauthn", &list)
	if len(list.Data) != 0 {
		t.Fatalf("bob sees alice's passkeys: %v", list.Data)
	}
	if st := bob.PostJSON("/api/webauthn/"+id+"/delete", pw(bob), nil); st != http.StatusNotFound {
		t.Fatalf("bob deleted alice's passkey: %d", st)
	}
	// Bob cannot use Alice's registration token.
	var opt struct {
		Options map[string]any
		Token   string
	}
	alice.MustPostJSON("/api/webauthn/attestation-options", pw(alice), &opt)
	k := newKey(t, srv)
	body := map[string]any{"deviceResponse": k.attest(opt.Options), "name": "x", "token": opt.Token}
	if st := bob.PostJSON("/api/webauthn", body, nil); st != http.StatusBadRequest {
		t.Fatalf("bob used alice's token: %d", st)
	}
	// Wrong password on delete.
	if st := alice.PostJSON("/api/webauthn/"+id+"/delete", map[string]any{"masterPasswordHash": "x"}, nil); st != http.StatusBadRequest {
		t.Fatalf("delete with wrong password: %d", st)
	}
	if st := alice.PostJSON("/api/webauthn/"+id+"/delete", pw(alice), nil); st/100 != 2 {
		t.Fatalf("delete: %d", st)
	}
	alice.MustGetJSON("/api/webauthn", &list)
	if len(list.Data) != 0 {
		t.Fatal("not deleted")
	}
}

func TestPasskeyUpdatePRF(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	k, _ := registerPasskey(t, srv, alice, "k")

	assertOpts := func(c *testutil.Client) (map[string]any, string) {
		var opt struct {
			Options map[string]any
			Token   string
		}
		c.MustPostJSON("/api/webauthn/assertion-options", pw(c), &opt)
		return opt.Options, opt.Token
	}
	keys := map[string]any{"encryptedUserKey": testutil.EncRSA2, "encryptedPublicKey": testutil.EncSym2, "encryptedPrivateKey": testutil.EncSym2}
	// Bob cannot update Alice's passkey even holding her authenticator response.
	o, tok := assertOpts(bob)
	body := map[string]any{"deviceResponse": k.assert(o), "token": tok}
	for kk, v := range keys {
		body[kk] = v
	}
	if st := bob.PutJSON("/api/webauthn", body, nil); st != http.StatusBadRequest {
		t.Fatalf("bob updated alice's passkey: %d", st)
	}
	o, tok = assertOpts(alice)
	body["deviceResponse"], body["token"] = k.assert(o), tok
	if st := alice.PutJSON("/api/webauthn", body, nil); st/100 != 2 {
		t.Fatalf("update: %d", st)
	}
	var list struct{ Data []map[string]any }
	alice.MustGetJSON("/api/webauthn", &list)
	if list.Data[0]["encryptedUserKey"] != testutil.EncRSA2 {
		t.Fatalf("not updated: %v", list.Data)
	}
}

func TestPasskeyLimit(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	for i := range 5 {
		registerPasskey(t, srv, alice, "k"+string(rune('0'+i)))
	}
	var opt struct {
		Options map[string]any
		Token   string
	}
	alice.MustPostJSON("/api/webauthn/attestation-options", pw(alice), &opt)
	body := map[string]any{"deviceResponse": newKey(t, srv).attest(opt.Options), "name": "six", "token": opt.Token}
	if st := alice.PostJSON("/api/webauthn", body, nil); st != http.StatusBadRequest {
		t.Fatalf("sixth passkey: %d", st)
	}
}
