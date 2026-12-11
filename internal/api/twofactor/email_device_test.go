package twofactor_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

const otherDeviceID = "11111111-2222-4333-8444-555555555555"

// A code mailed for a login on one device completes no login on another.
func TestEmailCodeBoundToDevice(t *testing.T) {
	srv := testutil.NewServer(t, emailOn)
	alice := srv.NewUser("alice@example.com")
	enableEmail(t, srv, alice)

	code := sendLoginMail(t, srv, alice)

	other := *alice
	other.DeviceID = otherDeviceID
	if st, out := loginWith(&other, twoFA(1, code)); st == http.StatusOK {
		t.Fatalf("code requested for device %s accepted for device %s: %v", alice.DeviceID, other.DeviceID, out["token_type"])
	}
	// The wrong device's attempt neither consumed nor replaced the code.
	if st, out := loginWith(alice, twoFA(1, code)); st != http.StatusOK {
		t.Fatalf("code for the requesting device: %d %v", st, out)
	}
}

// Two devices logging in at the same time each keep their own code, and a
// resend from one device replaces only that device's code.
func TestEmailCodesPerDevice(t *testing.T) {
	srv := testutil.NewServer(t, emailOn)
	alice := srv.NewUser("alice@example.com")
	enableEmail(t, srv, alice)
	other := *alice
	other.DeviceID = otherDeviceID

	codeA := sendLoginMail(t, srv, alice)
	codeB := sendLoginMail(t, srv, &other)
	if st, _ := loginWith(&other, twoFA(1, codeB)); st != http.StatusOK {
		t.Fatalf("device B with its own code: %d", st)
	}

	// Resend on A: the old code is replaced, the new one works.
	codeA2 := sendLoginMail(t, srv, alice)
	if codeA2 != codeA {
		if st, _ := loginWith(alice, twoFA(1, codeA)); st == http.StatusOK {
			t.Fatal("replaced code still accepted")
		}
	}
	if st, out := loginWith(alice, twoFA(1, codeA2)); st != http.StatusOK {
		t.Fatalf("device A with the resent code: %d %v", st, out)
	}
}

// send-email-login names the device its code is bound to.
func TestSendEmailLoginNeedsDevice(t *testing.T) {
	srv := testutil.NewServer(t, emailOn)
	alice := srv.NewUser("alice@example.com")
	enableEmail(t, srv, alice)
	srv.Mailer.Reset()
	st := alice.PostJSON("/api/two-factor/send-email-login", map[string]any{"email": alice.Email, "masterPasswordHash": alice.PasswordHash()}, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("no device identifier: %d", st)
	}
	if _, ok := srv.Mailer.Last("TwoFactorEmail", alice.Email); ok {
		t.Fatal("a code was mailed without a device")
	}
}
