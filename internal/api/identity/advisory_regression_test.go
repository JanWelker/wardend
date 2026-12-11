package identity_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// Vaultwarden 46ae59ea (legacy refresh token fallback): the refresh grant
// accepted any string that was not a decodable token as the raw device token,
// with no expiry, so a leaked bare device value never expired. Here a refresh
// token is only ever looked up by the hash of what the client presents, so
// neither the stored value (the hash) nor any other device identifier or
// empty value may stand in for it.
func TestAdvisoryRefreshAcceptsOnlyIssuedTokens(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("alice@example.com")
	var stored, prev string
	if err := srv.Deps.Store.DB().QueryRow(`SELECT refresh_token, refresh_token_prev FROM devices WHERE user_uuid=?`, c.UserID).Scan(&stored, &prev); err != nil {
		t.Fatal(err)
	}
	if stored == "" || stored == c.RefreshToken {
		t.Fatalf("setup: stored refresh value %q", stored)
	}
	for name, tok := range map[string]string{
		"stored value":      stored,
		"device identifier": c.DeviceID,
		"user id":           c.UserID,
		"empty":             "",
		"whitespace":        " ",
		"access token":      c.AccessToken,
		"garbage":           "not-a-token",
		"prefixed":          "Bearer " + c.RefreshToken,
		"upper case":        upper(c.RefreshToken),
	} {
		if tok == c.RefreshToken {
			continue
		}
		if st, next := refreshWith(c, tok); st == http.StatusOK || next != "" {
			t.Errorf("%s accepted as a refresh token: %d", name, st)
		}
	}
	// The real token still works, so the refusals above were not an outage.
	if st, _ := refreshWith(c, c.RefreshToken); st != http.StatusOK {
		t.Fatalf("real refresh token: %d", st)
	}
}

func upper(s string) string {
	b := []byte(s)
	for i, ch := range b {
		if ch >= 'a' && ch <= 'z' {
			b[i] = ch - 32
		}
	}
	return string(b)
}
