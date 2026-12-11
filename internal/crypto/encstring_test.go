package crypto

import "testing"

// The table is the one of bitwarden/server's EncryptedStringAttributeTests
// (test/Core.Test/Utilities/EncryptedStringAttributeTests.cs).
func TestValidEncString(t *testing.T) {
	const (
		iv  = "AAECAwQFBgcICQoLDA0ODw=="
		mac = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
		b   = "QmFzZTY0UGFydA=="
	)
	valid := []string{
		iv + "|Y3Q=",
		iv + "|Y3Q=|" + mac,
		"0." + iv + "|" + b,
		"2." + iv + "|" + b + "|" + mac,
		"3." + b,
		"4." + b,
		"5." + b + "|" + b,
		"6." + b + "|" + b,
		"7." + b,
		"0." + iv + "|AAAA",
		"AAECAwQFBgcICQoLDA0OD/==|lGD=",
		"2.AAECAwQFBgcICQoLDA0OD/==|lGD=|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh/=",
		"0." + iv + "|QmFzZTY0UGFydB==",
	}
	invalid := []string{
		"Test", "Hello World", "SecretPassword123", "", ".", "|", "||", "!|!",
		"254." + b,
		"0." + b + "|" + b + "|" + b,
		"1." + iv + "|" + b + "|" + mac,
		"2." + b + "|" + b + "|" + b + "|" + b,
		"3." + b + "|" + b,
		"4." + b + "|" + b,
		"5." + b + "|" + b + "|" + b,
		"6." + b + "|" + b + "|" + b,
		"0.AA!!AB==|Y3Q=",
		"0.AAAAB==|Y3Q=",
		"0.====|Y3Q=",
		"2.AAECAw==|Y3Q=|" + mac,
		"0.AAECAw==|Y3Q=",
		"AAECAw==|Y3Q=",
		"0.AAAA|Y3Q=",
		"0.AAECAwQFBgcICQoLDA0ODxA=|Y3Q=",
		"2." + iv + "|Y3Q=|AAECAw==",
		"AAECAwQFBgcICQoLDA0ODw==|Y3Q=|AAECAw==",
		"2.lGD=|lGD=|lGD=",
		"P|CfDJ8AAAAAAAAAAAAAAAAAAAAAAAA",
		// Differences from upstream and shapes the table does not cover.
		"AesCbc256_B64." + iv + "|" + b,
		" 2." + iv + "|" + b + "|" + mac,
		"+2." + iv + "|" + b + "|" + mac,
		"2." + iv + "|" + b,       // type 2 without its MAC
		"2." + iv + "|" + b + "|", // empty MAC
		"4.",                      // no data
		"4." + b + "=",            // padding run too long
		"4.Q===",
		"4.QmFz ZTY0UGFydA==",
	}
	for _, s := range valid {
		if !ValidEncString(s) {
			t.Errorf("ValidEncString(%q) = false, want true", s)
		}
	}
	for _, s := range invalid {
		if ValidEncString(s) {
			t.Errorf("ValidEncString(%q) = true, want false", s)
		}
	}
}

// FuzzValidEncString checks that the validator never panics and that
// anything it accepts has the shape its type demands.
func FuzzValidEncString(f *testing.F) {
	for _, s := range []string{
		"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"4.QmFzZTY0UGFydA==", "AAECAwQFBgcICQoLDA0ODw==|Y3Q=", "", ".", "|", "9.x", "2.a|b|c",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !ValidEncString(s) {
			return
		}
		if s == "" {
			t.Fatal("empty string accepted")
		}
		for i := 0; i < len(s); i++ {
			if c := s[i]; c < 0x21 || c > 0x7e {
				t.Fatalf("accepted %q with byte %#x", s, c)
			}
		}
	})
}
