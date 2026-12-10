package twofactor_test

import (
	"encoding/json"
	"testing"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/testutil"
)

func storedTokenHash(t *testing.T, srv *testutil.Server, userID string, typ int) string {
	t.Helper()
	tf, err := srv.Deps.Store.GetTwoFactor(t.Context(), userID, typ)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		TokenHash string `json:"tokenHash"`
	}
	if err := json.Unmarshal([]byte(tf.Data), &d); err != nil {
		t.Fatal(err)
	}
	return d.TokenHash
}

// CodeQL go/weak-sensitive-data-hashing: 6-digit codes were stored as plain
// SHA-256, which a leaked database reverses with 10^6 hashes. They are now an
// HMAC under a secret kept outside the database.
func TestShortCodesAreStoredKeyed(t *testing.T) {
	srv := testutil.NewServer(t, emailOn)
	alice := srv.NewUser("alice@example.com")
	enableEmail(t, srv, alice)
	code := sendLoginMail(t, srv, alice)
	h := storedTokenHash(t, srv, alice.UserID, 1)
	if h == crypto.HashToken(code) || h != crypto.HashCode(srv.Deps.CodeKey, crypto.PurposeEmail2FA, code) {
		t.Fatalf("email 2FA code not stored as a keyed hash: %q", h)
	}

	if st := alice.PostJSON("/api/accounts/request-otp", nil, nil); st/100 != 2 {
		t.Fatalf("request-otp: %d", st)
	}
	m, _ := srv.Mailer.Last("ProtectedActionToken", alice.Email)
	otp := m.Args["token"].(string)
	h = storedTokenHash(t, srv, alice.UserID, 2000)
	if h == crypto.HashToken(otp) || h != crypto.HashCode(srv.Deps.CodeKey, crypto.PurposeProtectedAction, otp) {
		t.Fatalf("protected-action OTP not stored as a keyed hash: %q", h)
	}
}
