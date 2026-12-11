package identity_test

import (
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// A non-ASCII address is refused at registration, so no look-alike account
// (Cyrillic "а" for "a") can be created next to an existing one.
func TestRegisterRefusesNonASCIIEmail(t *testing.T) {
	srv := testutil.NewServer(t)
	srv.NewUser("alice@example.com")
	for _, homograph := range []string{"аlice@example.com", "alice@еxample.com"} {
		c := srv.NewClient(homograph)
		if st, _ := c.Register(); st == 200 {
			t.Errorf("registration with non-ASCII address %q accepted", homograph)
		}
	}
}
