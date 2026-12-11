package accounts_test

import (
	"testing"

	"github.com/JanWelker/wardend/internal/api/accounts"
)

func TestValidEmailIsASCIIOnly(t *testing.T) {
	for e, want := range map[string]bool{
		"alice@example.com":           true,
		"a.b+c@sub.example.com":       true,
		"alice@localhost":             true,
		"alice@xn--bcher-kva.example": true,  // IDN domain in punycode form
		"аlice@example.com":           false, // Cyrillic a in the local part
		"alice@еxample.com":           false, // Cyrillic e in the domain
		"alice@bücher.example":        false,
		"İ@example.com":               false,
		"alice@@example.com":          false,
		"alice@example..com":          false,
		"al ice@example.com":          false,
		"alice@example.com\u007f":     false,
	} {
		if got := accounts.ValidEmail(e); got != want {
			t.Errorf("ValidEmail(%q) = %v, want %v", e, got, want)
		}
	}
}
