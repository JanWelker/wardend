package notify_test

import (
	"crypto/rsa"
	"sort"

	"github.com/JanWelker/wardend/internal/testutil"
)

type rsaKey struct {
	key *rsa.PrivateKey
	pub string
}

func newRSAKey() *rsaKey {
	k := testutil.NewRSAKey()
	return &rsaKey{key: k, pub: testutil.PublicKeyB64(k)}
}

func sortStrings(s []string) []string { sort.Strings(s); return s }
