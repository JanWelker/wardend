package identity_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/testutil"
)

// An account stored with fewer server-side PBKDF2 rounds than configured is
// re-hashed at its next successful login, and only then: a failed login must
// not change the stored hash. The account keeps working afterwards.
func TestLoginUpgradesStoredPasswordIterations(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("upgrade@example.com")
	ctx := context.Background()
	st := srv.Deps.Store

	// Put the account back to an older, weaker setting.
	u, err := st.GetUserByEmail(ctx, c.Email)
	if err != nil {
		t.Fatal(err)
	}
	const weak = testutil.PasswordIterations / 2
	if err := st.UpdatePasswordIterations(ctx, u, crypto.HashPassword(c.PasswordHash(), u.Salt, weak), weak); err != nil {
		t.Fatal(err)
	}

	bad := c.LoginForm()
	bad.Set("password", c.PasswordHash()+"x")
	if code, _ := c.Token(bad); code != http.StatusBadRequest {
		t.Fatalf("wrong password: status %d", code)
	}
	if u, _ = st.GetUser(ctx, u.ID); u.PasswordIterations != weak {
		t.Fatalf("a failed login upgraded the hash to %d rounds", u.PasswordIterations)
	}

	if code, out := c.Login(); code != http.StatusOK {
		t.Fatalf("login: %d %v", code, out)
	}
	u, err = st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u.PasswordIterations != testutil.PasswordIterations {
		t.Fatalf("iterations after login = %d, want %d", u.PasswordIterations, testutil.PasswordIterations)
	}
	if !crypto.VerifyPassword(c.PasswordHash(), u.Salt, u.PasswordHash, u.PasswordIterations) {
		t.Fatal("stored hash does not verify the password after the upgrade")
	}
	if code, out := c.Login(); code != http.StatusOK {
		t.Fatalf("login after the upgrade: %d %v", code, out)
	}
}
