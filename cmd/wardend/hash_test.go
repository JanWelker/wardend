package main

import (
	"os"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/crypto"
)

func runHash(t *testing.T, input string) (code int, out, errOut string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := w.WriteString(input); err != nil {
		t.Fatal(err)
	}
	w.Close()
	var o, e strings.Builder
	code = hashCommand(r, &o, &e)
	return code, o.String(), e.String()
}

// A passphrase with spaces from a pipe (the documented
// `echo '...' | wardend hash`) is hashed whole; length counts characters.
func TestHashFromPipe(t *testing.T) {
	for _, tc := range []struct {
		input, password string
		ok              bool
		why             string
	}{
		{"correct horse battery staple\n", "correct horse battery staple", true, ""},
		{"a-long-admin-password", "a-long-admin-password", true, ""},
		{"windows line ending\r\n", "windows line ending", true, ""},
		{"  leading and trailing  \n", "  leading and trailing  ", true, ""},
		{"äöüäöüäöüäöü\n", "äöüäöüäöüäöü", true, ""}, // 12 characters, 24 bytes
		{"short words\n", "", false, "11 characters, at least 12"},
		{"äöüäöü\n", "", false, "6 characters"},
		{"", "", false, "no password"},
		{"\n", "", false, "no password"},
		{strings.Repeat("x", 2000), "", false, "longer than"},
	} {
		code, out, errOut := runHash(t, tc.input)
		if !tc.ok {
			if code != 2 || out != "" || !strings.Contains(errOut, tc.why) {
				t.Errorf("%q: exit %d, out %q, err %q; want exit 2 saying %q", tc.input, code, out, errOut, tc.why)
			}
			continue
		}
		if code != 0 {
			t.Errorf("%q: exit %d: %s", tc.input, code, errOut)
			continue
		}
		phc := strings.TrimSpace(out)
		if ok, err := crypto.VerifyArgon2idPHC(phc, tc.password); err != nil || !ok {
			t.Errorf("%q: hash does not verify the password %q (%v)", tc.input, tc.password, err)
		}
		if strings.Contains(errOut, tc.password) {
			t.Errorf("%q: password echoed on stderr", tc.input)
		}
	}
}
