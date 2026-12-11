package twofactor_test

import (
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/testutil"
)

// GHSA-v6pg-v89r-w8wr (CVE-2026-27801): the attempts of a protected-action
// OTP (the mailed code that replaces the master password of accounts without
// one) were counted in a type that could overflow, the token was deleted
// after too many tries, and a new code could be requested at once, so a
// 6-digit code could be brute-forced across tokens. Wrong guesses must stay
// counted against the code, the correct code is then dead too, and a new
// code cannot be requested without the delay.
func TestAdvisoryProtectedOTPAttemptsAreBounded(t *testing.T) {
	srv := testutil.NewServer(t, emailOn)
	alice := srv.NewUser("alice@example.com")
	dropMasterPassword(t, srv, alice)
	code := requestOTP(t, srv, alice)
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	use := func(otp string) int {
		return alice.PostJSON("/api/accounts/api-key", map[string]any{"otp": otp}, nil)
	}
	// The configured number of attempts (3 by default) is used up by wrong
	// guesses, then even the right code is refused.
	for i := range 3 {
		if st := use(wrong); st != http.StatusBadRequest {
			t.Fatalf("wrong guess %d: %d", i, st)
		}
	}
	if st := use(code); st == http.StatusOK {
		t.Fatal("the code works after its attempts were used up")
	}
	// No fresh code without the delay, however many guesses failed.
	if st := alice.PostJSON("/api/accounts/request-otp", map[string]any{}, nil); st != http.StatusBadRequest {
		t.Fatalf("immediate second code: %d", st)
	}
	// After the delay a new code starts a new budget and works.
	srv.Clock.Advance(time.Minute)
	fresh := requestOTP(t, srv, alice)
	if st := use(fresh); st != http.StatusOK {
		t.Fatalf("fresh code: %d", st)
	}
}

// GHSA-x7g7-cgx5-jhx2 (CVE-2026-31835): the WebAuthn second factor saved
// state taken from the authenticator data (the backup flags) before the
// assertion signature was verified, so someone who knew the password could
// corrupt the stored credential and lock the owner out. Wardend keeps the
// signature counter as the only mutable credential state: a forged assertion
// with a huge counter, forged flags and a bad signature must leave it alone.
func TestAdvisoryForgedWebAuthnAssertionChangesNothing(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	key := registerSecurityKey(t, srv, alice, 1)

	forge := func(opts map[string]any, counter uint32, flags byte, breakSig bool) string {
		a := key.assertWith(opts, counter)
		resp := a["response"].(map[string]any)
		ad, _ := base64.RawURLEncoding.DecodeString(resp["authenticatorData"].(string))
		ad[32] |= flags
		resp["authenticatorData"] = base64.RawURLEncoding.EncodeToString(ad)
		if breakSig {
			sig, _ := base64.RawURLEncoding.DecodeString(resp["signature"].(string))
			sig[len(sig)-1] ^= 0xff
			resp["signature"] = base64.RawURLEncoding.EncodeToString(sig)
		}
		return mustJSON(t, a)
	}
	for _, f := range []struct {
		name  string
		flags byte
		bad   bool
	}{{"flags changed after signing", 0x18, false}, {"flags and signature forged", 0x18, true}, {"signature forged", 0, true}} {
		opts := webAuthnPrompt(t, alice)
		if st, _ := loginWith(alice, twoFA(7, forge(opts, 1_000_000, f.flags, f.bad))); st == http.StatusOK {
			t.Fatalf("%s: forged assertion accepted", f.name)
		}
	}
	// The credential is as it was: a genuine assertion still logs in, with a
	// counter far below the forged ones.
	opts := webAuthnPrompt(t, alice)
	if st, out := loginWith(alice, twoFA(7, mustJSON(t, key.assert(opts)))); st != http.StatusOK {
		t.Fatalf("genuine assertion after the forged ones: %d %v", st, out)
	}
}
