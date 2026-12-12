package app

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/clock"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
)

func testLimiters(t *testing.T) (*Limiters, *clock.Fake) {
	t.Helper()
	cfg := config.Default()
	cfg.LoginRateLimit = config.RateLimit{PerMinute: 1, Burst: 3}
	cfg.LoginAccountRateLimit = config.RateLimit{PerMinute: 1, Burst: 5}
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	return NewLimiters(cfg, clk), clk
}

// Failed logins are charged per (account, IP) pair; once the pair budget
// is spent the attempt is refused before any secret is checked, other IPs
// stay unaffected, and the budget refills with time.
func TestLoginFailedBlocksPairUntilRefill(t *testing.T) {
	l, clk := testLimiters(t)
	ip := netip.MustParseAddr("192.0.2.1")
	other := netip.MustParseAddr("192.0.2.2")
	if l.LoginBlocked("acct:a", ip, true) {
		t.Fatal("blocked before any failure")
	}
	for range 3 {
		l.LoginFailed("acct:a", ip)
	}
	if !l.LoginBlocked("acct:a", ip, true) {
		t.Fatal("pair not blocked after the budget was spent")
	}
	if l.LoginBlocked("acct:a", other, true) {
		t.Fatal("another IP blocked by the pair budget")
	}
	if l.LoginBlocked("acct:b", ip, true) {
		t.Fatal("another account blocked by the pair budget")
	}
	clk.Advance(2 * time.Minute)
	if l.LoginBlocked("acct:a", ip, true) {
		t.Fatal("still blocked after the budget refilled")
	}
}

// The account-wide backstop blocks unknown devices only: the owner's known
// device must still get in while an attacker spreads guesses over IPs.
func TestLoginBlockedAccountBackstopSparesKnownDevice(t *testing.T) {
	l, _ := testLimiters(t)
	for i := range 5 {
		l.LoginFailed("acct:a", netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}))
	}
	fresh := netip.MustParseAddr("203.0.113.9")
	if !l.LoginBlocked("acct:a", fresh, false) {
		t.Fatal("unknown device not blocked by the account backstop")
	}
	if l.LoginBlocked("acct:a", fresh, true) {
		t.Fatal("known device blocked by the account backstop")
	}
}

// LoginAttempt charges before the check; the refund of a correct secret
// gives the token back so only failures stay charged.
func TestLoginAttemptChargesBeforeAndRefunds(t *testing.T) {
	l, _ := testLimiters(t)
	ip := netip.MustParseAddr("192.0.2.1")
	var refunds []func()
	for range 3 {
		refund, ok := l.LoginAttempt("acct:a", ip, true)
		if !ok {
			t.Fatal("attempt refused within budget")
		}
		refunds = append(refunds, refund)
	}
	if _, ok := l.LoginAttempt("acct:a", ip, true); ok {
		t.Fatal("parallel attempts beyond the budget all passed")
	}
	refunds[0]()
	if _, ok := l.LoginAttempt("acct:a", ip, true); !ok {
		t.Fatal("refund of a correct secret did not free the budget")
	}
}

// The hash budget is per user and a user who spent it gets 429; a wait for a
// global slot ends with 429 when the caller gives up.
func TestHashSlotLimits(t *testing.T) {
	l, _ := testLimiters(t)
	ctx := context.Background()
	for range 20 {
		release, err := l.HashSlot(ctx, "u1")
		if err != nil {
			t.Fatalf("within burst: %v", err)
		}
		release()
	}
	_, err := l.HashSlot(ctx, "u1")
	var he *httpx.Error
	if !errors.As(err, &he) || he.Status != 429 {
		t.Fatalf("over budget: %v", err)
	}
	r2, err := l.HashSlot(ctx, "u2")
	if err != nil {
		t.Fatalf("another user affected: %v", err)
	}
	r2()

	// Fill every global slot, then a cancelled caller must not wait forever.
	l.PasswordHash = nil
	var held []func()
	for i := 0; i < cap(l.hashSlots); i++ {
		r, err := l.HashSlot(ctx, "x")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, r)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := l.HashSlot(cctx, "x"); err == nil {
		t.Fatal("slot granted while all slots are taken")
	}
	for _, r := range held {
		r()
	}
}

// Defaults that stand in for a module that is not installed must fail
// closed where they guard a secret.
func TestFailClosedDefaults(t *testing.T) {
	h := NewHooks()
	ctx := context.Background()
	if err := h.ProtectedAction().VerifyOTP(ctx, &model.User{}, "123456"); err == nil {
		t.Fatal("default protected-action verifier accepts an OTP")
	}
	if err := h.SSOSessions().Refresh(ctx, &model.User{}, &model.Device{}); err == nil {
		t.Fatal("default SSO session check lets a refresh through")
	}
	if ok, err := h.AuthRequests().MarkUsed(ctx, "r"); ok || err != nil {
		t.Fatalf("default MarkUsed = %v, %v", ok, err)
	}
}
