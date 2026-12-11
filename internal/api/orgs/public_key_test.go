package orgs_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// The organization public key is handed to every member (and member clients
// encrypt to it), so only an RSA SubjectPublicKeyInfo is stored: not a
// private key, not another key type, not a blob.
func TestOrganizationPublicKeyIsParsed(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	k := testutil.NewSymmetricKey()
	wrapped, err := testutil.RSAEncrypt(owner.PublicKey, k.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	rk := testutil.NewRSAKey()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	bad := map[string]string{
		"pkcs8 private key": b64(testutil.PrivateKeyDER(rk)),
		"ecdsa public key":  b64(ecDER),
		"not a key":         "AAAA",
		"plain text":        "not base64!",
	}
	priv := k.Encrypt(testutil.PrivateKeyDER(rk))
	create := func(pub string) (int, map[string]any) {
		var out map[string]any
		st := owner.PostJSON("/api/organizations", map[string]any{
			"name": "Org", "billingEmail": owner.Email, "collectionName": k.EncryptString("Default"), "key": wrapped,
			"keys": map[string]any{"publicKey": pub, "encryptedPrivateKey": priv},
		}, &out)
		return st, out
	}
	for name, pub := range bad {
		if st, out := create(pub); st != http.StatusBadRequest {
			t.Errorf("create with %s: %d %v, want 400", name, st, out)
		}
	}
	st, out := create(testutil.PublicKeyB64(rk))
	if st != http.StatusOK {
		t.Fatalf("create with a real key: %d %v", st, out)
	}
	var pk struct{ PublicKey string }
	if st := owner.GetJSON("/api/organizations/"+out["id"].(string)+"/public-key", &pk); st != http.StatusOK || pk.PublicKey != testutil.PublicKeyB64(rk) {
		t.Fatalf("public key: %d %q", st, pk.PublicKey)
	}

	// The keys endpoint of an organization without a pair.
	var bare map[string]any
	if st := owner.PostJSON("/api/organizations", map[string]any{
		"name": "Org2", "billingEmail": owner.Email, "collectionName": k.EncryptString("Default"), "key": wrapped,
	}, &bare); st != http.StatusOK {
		t.Fatalf("create without keys: %d %v", st, bare)
	}
	path := "/api/organizations/" + bare["id"].(string) + "/keys"
	for name, pub := range bad {
		if st := owner.PostJSON(path, map[string]any{"publicKey": pub, "encryptedPrivateKey": priv}, nil); st != http.StatusBadRequest {
			t.Errorf("keys with %s: %d, want 400", name, st)
		}
	}
	if st := owner.PostJSON(path, map[string]any{"publicKey": testutil.PublicKeyB64(rk), "encryptedPrivateKey": priv}, nil); st != http.StatusOK {
		t.Fatalf("keys with a real key: %d", st)
	}
}
