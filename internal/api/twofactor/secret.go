package twofactor

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Secrets of two-step login methods that the server must read back to check
// a login (the authenticator key, a user's own Duo application keys) are
// stored encrypted under the code key (crypto.Seal), so a copy of the
// database without the data directory does not contain them. The value is
// bound to the user and the method, so a value copied into another row does
// not decrypt there. Other rows hold nothing to protect this way: YubiKey
// and WebAuthn rows hold public identifiers, emailed codes are keyed hashes,
// a Duo row without data uses the server's global keys.
//
// sealedPrefix versions the format and tells encrypted values from the clear
// ones written before; a clear value is never a valid base32 key or JSON
// object starting with it.
const sealedPrefix = "sealed:v1:"

// errSecretUnreadable means a stored secret does not decrypt with the code
// key in use: the key file was replaced. The method stays enrolled (never
// treated as off) but cannot be used until the user sets it up again.
var errSecretUnreadable = errors.New("two-step login secret does not decrypt with the current code key")

// sealedTypes are the provider types whose data is a secret.
var sealedTypes = []int{TypeAuthenticator, TypeDuo}

func secretAAD(userID string, atype int) []byte {
	return []byte("twofactor|" + userID + "|" + strconv.Itoa(atype))
}

// sealSecret returns the stored form of plain for the user's row of type
// atype. An empty value stays empty (a Duo row that uses the global keys).
func sealSecret(key crypto.CodeKey, userID string, atype int, plain string) string {
	if plain == "" {
		return ""
	}
	return sealedPrefix + crypto.Seal(key, crypto.PurposeTwoFactorSecret, []byte(plain), secretAAD(userID, atype))
}

// openSecret returns the clear secret of tf. A value without the prefix was
// stored before encryption and is returned as it is.
func openSecret(key crypto.CodeKey, tf *model.TwoFactor) (string, error) {
	s, ok := strings.CutPrefix(tf.Data, sealedPrefix)
	if !ok {
		return tf.Data, nil
	}
	b, err := crypto.Open(key, crypto.PurposeTwoFactorSecret, s, secretAAD(tf.UserID, tf.Type))
	if err != nil {
		return "", errSecretUnreadable
	}
	return string(b), nil
}

// sealStoredSecrets runs at start-up, after the migrations: it encrypts the
// secrets still stored in clear (rows from before encryption, or written
// by an older version) in one transaction, each with an UPDATE guarded by
// the clear value it replaces, so running it again, or on two instances
// at once, changes nothing further. It returns how many rows it encrypted
// and how many encrypted rows do not decrypt with the current code key.
func sealStoredSecrets(ctx context.Context, d *app.Deps) (sealed, unreadable int, err error) {
	rows, err := d.Store.ListTwoFactorsOfTypes(ctx, sealedTypes...)
	if err != nil {
		return 0, 0, err
	}
	var inClear []*model.TwoFactor
	for _, tf := range rows {
		switch {
		case tf.Data == "":
		case strings.HasPrefix(tf.Data, sealedPrefix):
			if _, err := openSecret(d.CodeKey, tf); err != nil {
				unreadable++
			}
		default:
			inClear = append(inClear, tf)
		}
	}
	if len(inClear) == 0 {
		return 0, unreadable, nil
	}
	err = d.Store.Tx(ctx, func(tx *store.Store) error {
		sealed = 0
		for _, tf := range inClear {
			ok, err := tx.SwapTwoFactorData(ctx, tf.UserID, tf.Type, tf.Data,
				sealSecret(d.CodeKey, tf.UserID, tf.Type, tf.Data))
			if err != nil {
				return err
			}
			if ok {
				sealed++
			}
		}
		return nil
	})
	if err != nil {
		return 0, unreadable, err
	}
	return sealed, unreadable, nil
}

// startUpSecrets encrypts clear secrets and reports unreadable ones in the log.
func startUpSecrets(ctx context.Context, d *app.Deps) error {
	sealed, unreadable, err := sealStoredSecrets(ctx, d)
	if err != nil {
		return err
	}
	if sealed > 0 {
		d.Log.Info("two-step login secrets encrypted with the code key", "rows", sealed)
	}
	if unreadable > 0 {
		d.Log.Warn("two-step login secrets do not decrypt with the code key in the data directory (code.key replaced?): "+
			"these methods stay enrolled but cannot be used; the users log in with their recovery code or another method "+
			"and set them up again, or an administrator removes their two-step login", "rows", unreadable)
	}
	return nil
}
