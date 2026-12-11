package vault_test

import (
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// TestCipherLeafEncStrings walks every kind of leaf upstream annotates: a
// well-formed value is stored, plain text in the same place is refused.
func TestCipherLeafEncStrings(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	enc := alice.UserKey.EncryptString("x")
	const plain = "plain text"

	with := func(typ int, key string, obj map[string]any, extra map[string]any) map[string]any {
		b := map[string]any{"type": typ, "name": enc, key: obj}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	note := func(extra map[string]any) map[string]any {
		return with(2, "secureNote", map[string]any{"type": 0}, extra)
	}
	login := func(obj map[string]any) map[string]any { return with(1, "login", obj, nil) }
	cases := []struct {
		name string
		body func(v string) map[string]any
	}{
		{"login username", func(v string) map[string]any { return login(map[string]any{"username": v}) }},
		{"login password", func(v string) map[string]any { return login(map[string]any{"password": v}) }},
		{"login totp", func(v string) map[string]any { return login(map[string]any{"totp": v}) }},
		{"login legacy uri", func(v string) map[string]any { return login(map[string]any{"uri": v}) }},
		{"login uri", func(v string) map[string]any {
			return login(map[string]any{"uris": []any{map[string]any{"uri": v}}})
		}},
		{"login uri checksum", func(v string) map[string]any {
			return login(map[string]any{"uris": []any{map[string]any{"uri": enc, "uriChecksum": v}}})
		}},
		{"login pascal case", func(v string) map[string]any { return login(map[string]any{"Password": v}) }},
		{"login duplicate keys of other case", func(v string) map[string]any {
			return login(map[string]any{"password": enc, "Password": v})
		}},
		{"fido2 credential", func(v string) map[string]any {
			return login(map[string]any{"fido2Credentials": []any{map[string]any{"keyValue": v}}})
		}},
		{"card number", func(v string) map[string]any { return with(3, "card", map[string]any{"number": v}, nil) }},
		{"identity ssn", func(v string) map[string]any { return with(4, "identity", map[string]any{"ssn": v}, nil) }},
		{"ssh private key", func(v string) map[string]any { return with(5, "sshKey", map[string]any{"privateKey": v}, nil) }},
		{"bank account number", func(v string) map[string]any {
			return with(6, "bankAccount", map[string]any{"accountNumber": v}, nil)
		}},
		{"drivers license number", func(v string) map[string]any {
			return with(7, "driversLicense", map[string]any{"licenseNumber": v}, nil)
		}},
		{"passport number", func(v string) map[string]any {
			return with(8, "passport", map[string]any{"passportNumber": v}, nil)
		}},
		{"custom field value", func(v string) map[string]any {
			return note(map[string]any{"fields": []any{map[string]any{"type": 0, "name": enc, "value": v}}})
		}},
		{"password history", func(v string) map[string]any {
			return note(map[string]any{"passwordHistory": []any{map[string]any{"password": v}}})
		}},
		{"notes", func(v string) map[string]any { return note(map[string]any{"notes": v}) }},
		{"cipher key", func(v string) map[string]any { return note(map[string]any{"key": v}) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if st := alice.PostJSON("/api/ciphers", tc.body(enc), nil); !is2xx(st) {
				t.Errorf("well-formed value refused: %d", st)
			}
			if st := alice.PostJSON("/api/ciphers", tc.body(plain), nil); is2xx(st) {
				t.Errorf("plain text accepted: %d", st)
			}
		})
	}
}

// TestCipherNullAndRSALeaves checks the values upstream lets through: null
// leaves, and RSA encrypted strings where a client sends them.
func TestCipherNullAndRSALeaves(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	b := loginBody(alice, "n")
	b["login"].(map[string]any)["totp"] = nil
	b["login"].(map[string]any)["username"] = testutil.EncRSA
	if st := alice.PostJSON("/api/ciphers", b, nil); !is2xx(st) {
		t.Errorf("null totp and RSA username refused: %d", st)
	}
}
