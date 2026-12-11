package vault_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/testutil"
)

// bitwarden/server validates every EncString field with
// EncryptedStringAttribute (known encryption type, base64 pieces, IV 16 bytes
// and MAC 32 bytes for type 2). Each request below must be refused: plain
// text, a type 2 value without its MAC, unknown types, and key material
// that lost a piece.

// stripMAC turns "2.iv|ct|mac" into "2.iv|ct": a type-2 string without its
// MAC, the downgrade shape.
func stripMAC(s string) string {
	return s[:strings.LastIndexByte(s, '|')]
}

func TestEncStringValidationOnWrite(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	valid := alice.UserKey.EncryptString("x")

	cipher := func(name, password string) map[string]any {
		b := loginBody(alice, "n")
		if name != "" {
			b["name"] = name
		}
		if password != "" {
			b["login"].(map[string]any)["password"] = password
		}
		return b
	}
	send := func(key, name string) map[string]any {
		return map[string]any{"type": 0, "key": key, "name": name,
			"text":         map[string]any{"text": valid, "hidden": false},
			"deletionDate": srv.Clock.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339), "disabled": false}
	}
	cases := []struct {
		name, path string
		body       any
	}{
		{"cipher name type 2 without MAC", "/api/ciphers", cipher(stripMAC(valid), "")},
		{"cipher name unsupported type 1", "/api/ciphers", cipher("1."+valid[2:], "")},
		{"cipher name unknown type 9", "/api/ciphers", cipher("9.x", "")},
		{"cipher name type 2 non-base64", "/api/ciphers", cipher("2.not base64!", "")},
		{"cipher login.password plaintext", "/api/ciphers", cipher("", "hunter2")},
		{"folder name plaintext", "/api/folders", map[string]any{"name": "My bank logins"}},
		{"send key plaintext", "/api/sends", send("plain-send-key", valid)},
		{"send name plaintext", "/api/sends", send(valid, "plain send name")},
	}
	accepted := 0
	for _, tc := range cases {
		st := alice.PostJSON(tc.path, tc.body, nil)
		if is2xx(st) {
			accepted++
			t.Errorf("%s: accepted (%d); must be refused", tc.name, st)
		}
	}

	// Key material: register/finish with a MAC-less master-key-wrapped user
	// key (upstream MasterPasswordUnlockDataRequestModel is [EncryptedString]).
	bob := srv.NewClient("bob@example.com")
	var tok string
	bob.MustPostJSON("/identity/accounts/register/send-verification-email", map[string]any{"email": bob.Email}, &tok)
	body := bob.RegisterBody(tok)
	body["masterPasswordUnlock"].(map[string]any)["masterKeyWrappedUserKey"] = stripMAC(bob.ProtectedKey)
	if st := bob.PostJSON("/identity/accounts/register/finish", body, nil); is2xx(st) {
		t.Errorf("register with MAC-less wrapped user key: accepted (%d)", st)
	}

	// Key rotation with a MAC-less master-key-wrapped user key and a
	// plaintext account private key (upstream: both [EncryptedString]).
	newKey := testutil.NewSymmetricKey()
	wrapped := alice.StretchedKey.Encrypt(newKey.Bytes())
	rotate := func(userKey, privateKey string) (int, string) {
		rot := map[string]any{
			"oldMasterKeyAuthenticationHash": alice.PasswordHash(),
			"accountUnlockData": map[string]any{
				"masterPasswordUnlockData": map[string]any{
					"kdfType": 0, "iterations": testutil.ClientKDFIter, "email": alice.Email,
					"masterKeyAuthenticationHash": alice.PasswordHash(),
					"masterKeyEncryptedUserKey":   userKey,
				},
				"emergencyAccessUnlockData": []any{}, "organizationAccountRecoveryUnlockData": []any{},
				"passkeyUnlockData": []any{}, "deviceKeyUnlockData": []any{},
			},
			"accountKeys": map[string]any{
				"userKeyEncryptedAccountPrivateKey": privateKey,
				"accountPublicKey":                  alice.PublicKey,
			},
			"accountData": map[string]any{"ciphers": []any{}, "folders": []any{}, "sends": []any{}},
		}
		// The folder and send created above (if accepted) must be included.
		var folders struct{ Data []map[string]any }
		alice.MustGetJSON("/api/folders", &folders)
		fs := []any{}
		for _, f := range folders.Data {
			fs = append(fs, map[string]any{"id": f["id"], "name": newKey.EncryptString("f")})
		}
		var sends struct{ Data []map[string]any }
		alice.MustGetJSON("/api/sends", &sends)
		ss := []any{}
		for _, s := range sends.Data {
			ss = append(ss, map[string]any{"id": s["id"], "key": newKey.EncryptString("k")})
		}
		var ciphers struct{ Data []map[string]any }
		alice.MustGetJSON("/api/ciphers", &ciphers)
		cs := []any{}
		for _, c := range ciphers.Data {
			cs = append(cs, map[string]any{"id": c["id"], "type": 1, "name": newKey.EncryptString("r"), "login": map[string]any{}})
		}
		ad := rot["accountData"].(map[string]any)
		ad["folders"], ad["sends"], ad["ciphers"] = fs, ss, cs
		return alice.ErrorMessage("POST", "/api/accounts/key-management/rotate-user-account-keys", rot)
	}
	if st, msg := rotate(stripMAC(wrapped), "2.not-a-wrapped-private-key"); is2xx(st) {
		t.Errorf("key rotation with MAC-less user key: accepted (%d)", st)
	} else {
		t.Logf("rotation refused: %d %s", st, msg)
	}
	if st, msg := rotate(wrapped, "2.not-a-wrapped-private-key"); is2xx(st) {
		t.Errorf("key rotation with a malformed account private key: accepted (%d)", st)
	} else {
		t.Logf("rotation refused: %d %s", st, msg)
	}
	_ = http.StatusOK
	t.Logf("%d of %d field cases accepted", accepted, len(cases))
}
