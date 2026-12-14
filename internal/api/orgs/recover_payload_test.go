package orgs_test

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// Current clients send the new password as authentication and unlock data,
// each with the member's KDF and salt, instead of a bare hash and key.
func TestAdminRecoverAuthenticationAndUnlockData(t *testing.T) {
	r := newRecoveryEnv(t)
	path := r.o.path("/users/" + r.uID + "/recover-account")
	u0, err := r.Deps.Store.GetUser(t.Context(), r.u.UserID)
	if err != nil {
		t.Fatal(err)
	}

	pw := "a recovered password"
	mk := testutil.MasterKey(pw, r.u.Email, testutil.ClientKDFIter)
	hash := testutil.MasterPasswordHash(mk, pw)
	wrapped := testutil.StretchMasterKey(mk).Encrypt(testutil.NewSymmetricKey().Bytes())
	kdf := map[string]any{"kdfType": 0, "iterations": testutil.ClientKDFIter}
	otherKDF := map[string]any{"kdfType": 0, "iterations": testutil.ClientKDFIter + 1}
	payload := func(salt string, ak, uk map[string]any) map[string]any {
		return map[string]any{
			"resetMasterPassword": true,
			"authenticationData":  map[string]any{"salt": salt, "kdf": ak, "masterPasswordAuthenticationHash": hash},
			"unlockData":          map[string]any{"salt": salt, "kdf": uk, "masterKeyWrappedUserKey": wrapped},
		}
	}
	unchanged := func(when string) {
		t.Helper()
		u, err := r.Deps.Store.GetUser(t.Context(), r.u.UserID)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(u.PasswordHash, u0.PasswordHash) || u.AKey != u0.AKey || u.SecurityStamp != u0.SecurityStamp {
			t.Fatalf("the account changed: %s", when)
		}
	}

	for name, tc := range map[string]struct {
		body map[string]any
		want int
	}{
		"kdf of the account differs": {payload(r.u.Email, otherKDF, otherKDF), http.StatusBadRequest},
		"halves with other kdfs":     {payload(r.u.Email, kdf, otherKDF), http.StatusBadRequest},
		"salt differs":               {payload("someone@example.com", kdf, kdf), http.StatusBadRequest},
		"only authentication data": {map[string]any{"resetMasterPassword": true,
			"authenticationData": map[string]any{"salt": r.u.Email, "kdf": kdf, "masterPasswordAuthenticationHash": hash}}, http.StatusUnprocessableEntity},
		"both forms": {func() map[string]any {
			b := payload(r.u.Email, kdf, kdf)
			b["newMasterPasswordHash"], b["key"] = hash, wrapped
			return b
		}(), http.StatusBadRequest},
		"placeholder key": {func() map[string]any {
			b := payload(r.u.Email, kdf, kdf)
			b["unlockData"].(map[string]any)["masterKeyWrappedUserKey"] = "2.abc"
			return b
		}(), http.StatusUnprocessableEntity},
	} {
		if st := status(r.owner, "PUT", path, tc.body); st != tc.want {
			t.Errorf("%s: %d, want %d", name, st, tc.want)
		}
		unchanged(name)
	}
	// A member without the right to recover cannot use either form.
	if st := status(r.user2, "PUT", path, payload(r.u.Email, kdf, kdf)); st != http.StatusForbidden {
		t.Errorf("member: %d", st)
	}
	unchanged("a member's request")

	if st := status(r.admin, "PUT", path, payload(r.u.Email, kdf, kdf)); st != http.StatusOK {
		t.Fatalf("recover: %d", st)
	}
	u, err := r.Deps.Store.GetUser(t.Context(), r.u.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if u.AKey != wrapped || bytes.Equal(u.PasswordHash, u0.PasswordHash) || u.SecurityStamp == u0.SecurityStamp {
		t.Fatal("the new password was not set, or the stamp not rotated")
	}
	if !r.eventTypes(r.owner)[1508] {
		t.Error("no password reset event")
	}
}
