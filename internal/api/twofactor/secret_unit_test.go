package twofactor

import (
	"errors"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
)

func TestSealSecret(t *testing.T) {
	key := crypto.CodeKey(crypto.RandomBytes(crypto.CodeSecretLen))
	other := crypto.CodeKey(crypto.RandomBytes(crypto.CodeSecretLen))
	const user, user2 = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	const plain = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

	sealed := sealSecret(key, user, TypeAuthenticator, plain)
	if !strings.HasPrefix(sealed, sealedPrefix) || strings.Contains(sealed, plain) {
		t.Fatalf("sealed: %q", sealed)
	}
	if sealSecret(key, user, TypeAuthenticator, plain) == sealed {
		t.Fatal("two seals of one value are equal")
	}
	if sealSecret(key, user, TypeDuo, "") != "" {
		t.Fatal("an empty value was sealed")
	}
	row := func(userID string, typ int, data string) *model.TwoFactor {
		return &model.TwoFactor{UserID: userID, Type: typ, Data: data}
	}
	if got, err := openSecret(key, row(user, TypeAuthenticator, sealed)); err != nil || got != plain {
		t.Fatalf("round trip: %q %v", got, err)
	}
	// Values stored before encryption are read as they are.
	if got, err := openSecret(key, row(user, TypeAuthenticator, plain)); err != nil || got != plain {
		t.Fatalf("clear value: %q %v", got, err)
	}
	for name, tc := range map[string]struct {
		key crypto.CodeKey
		tf  *model.TwoFactor
	}{
		"other code key": {other, row(user, TypeAuthenticator, sealed)},
		"other user":     {key, row(user2, TypeAuthenticator, sealed)},
		"other method":   {key, row(user, TypeDuo, sealed)},
		"truncated":      {key, row(user, TypeAuthenticator, sealed[:len(sealed)-4])},
		"prefix only":    {key, row(user, TypeAuthenticator, sealedPrefix)},
		"not base64":     {key, row(user, TypeAuthenticator, sealedPrefix+"!!!!")},
	} {
		if got, err := openSecret(tc.key, tc.tf); !errors.Is(err, errSecretUnreadable) || got != "" {
			t.Errorf("%s: %q %v, want errSecretUnreadable", name, got, err)
		}
	}
}
