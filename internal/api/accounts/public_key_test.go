package accounts_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/testutil"
)

func badPublicKeys(t *testing.T) map[string]string {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	smallDER, err := x509.MarshalPKIXPublicKey(&small.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"pkcs8 private key": b64(testutil.PrivateKeyDER(testutil.NewRSAKey())),
		"ecdsa public key":  b64(ecDER),
		"rsa 1024":          b64(smallDER),
		"not a key":         "AAAA",
		"plain text":        "not base64!",
	}
}

// The account public key is served to every user who looks the account up,
// so registration only stores an RSA SubjectPublicKeyInfo: a private key
// pasted into the field by a buggy client is refused, not published.
func TestRegistrationRefusesBadPublicKey(t *testing.T) {
	srv := testutil.NewServer(t)
	for name, pub := range badPublicKeys(t) {
		c := srv.NewClient("bad@example.com")
		c.PublicKey = pub
		if st, _ := c.Register(); st != http.StatusBadRequest {
			t.Errorf("register with %s: %d, want 400", name, st)
		}
	}
	// The same address registers with a real key afterwards.
	good := srv.NewClient("bad@example.com")
	good.MustRegister()
	good.MustLogin()
	other := srv.NewUser("other@example.com")
	var out struct{ PublicKey string }
	if st := other.GetJSON("/api/users/"+good.UserID+"/public-key", &out); st != http.StatusOK || out.PublicKey != good.PublicKey {
		t.Fatalf("public-key: %d %q", st, out.PublicKey)
	}
}

// POST /api/accounts/keys (an account without keys) checks the key the same
// way, for the legacy and the accountKeys body.
func TestPostKeysRefusesBadPublicKey(t *testing.T) {
	srv := testutil.NewServer(t)
	// An account without keys (what an account created by an SSO or a
	// trusted-device flow looks like).
	c := srv.NewUser("keyless@example.com")
	u, err := srv.Deps.Store.GetUser(context.Background(), c.UserID)
	if err != nil {
		t.Fatal(err)
	}
	u.PrivateKey, u.PublicKey = nil, nil
	if err := srv.Deps.Store.UpdateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	for name, pub := range badPublicKeys(t) {
		legacy := map[string]any{"publicKey": pub, "encryptedPrivateKey": c.EncPrivateKey}
		if st := c.PostJSON("/api/accounts/keys", legacy, nil); st != http.StatusBadRequest {
			t.Errorf("legacy keys with %s: %d, want 400", name, st)
		}
		v1 := map[string]any{"accountKeys": map[string]any{
			"userKeyEncryptedAccountPrivateKey": c.EncPrivateKey, "accountPublicKey": pub,
		}}
		if st := c.PostJSON("/api/accounts/keys", v1, nil); st != http.StatusBadRequest {
			t.Errorf("accountKeys with %s: %d, want 400", name, st)
		}
		v2 := map[string]any{"accountKeys": map[string]any{
			"publicKeyEncryptionKeyPair": map[string]any{"wrappedPrivateKey": c.EncPrivateKey, "publicKey": pub},
		}}
		if st := c.PostJSON("/api/accounts/keys", v2, nil); st != http.StatusBadRequest {
			t.Errorf("publicKeyEncryptionKeyPair with %s: %d, want 400", name, st)
		}
	}
	if st := c.PostJSON("/api/accounts/keys", map[string]any{"publicKey": c.PublicKey, "encryptedPrivateKey": c.EncPrivateKey}, nil); st != http.StatusOK {
		t.Fatalf("keys with a real key: %d", st)
	}
}

// Key rotation resends the stored public key. An account stored before the
// check existed (rows are never re-validated) must still rotate.
func TestValidateAccountKeysAcceptsTheStoredKey(t *testing.T) {
	c := testutil.NewServer(t).NewClient("rot@example.com")
	stored := "legacy-blob-stored-before-the-check"
	ak := &accounts.AccountKeysJSON{UserKeyEncryptedAccountPrivateKey: c.EncPrivateKey, AccountPublicKey: stored}
	if _, err := accounts.ValidateAccountKeysFor(ak, nil, &stored); err != nil {
		t.Fatalf("resending the stored key: %v", err)
	}
	if _, err := accounts.ValidateAccountKeysFor(ak, nil, nil); err == nil {
		t.Fatal("a new key that is no RSA public key was accepted")
	}
	other := "another-blob"
	if _, err := accounts.ValidateAccountKeysFor(ak, nil, &other); err == nil {
		t.Fatal("a changed key that is no RSA public key was accepted")
	}
	ak.AccountPublicKey = c.PublicKey
	if _, err := accounts.ValidateAccountKeysFor(ak, nil, nil); err != nil {
		t.Fatalf("a real key: %v", err)
	}
}
