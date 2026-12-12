package identity

import (
	"context"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Persistent throttle of master password checks before login.
//
// The in-memory limiters (app.Limiters.LoginAttempt) stay the first line: they
// are cheap and keep floods away from the database, but they start empty after
// a restart and are per instance. Behind them every master password check is
// counted in the database, per login address: after threshold consecutive
// failures the address waits for a window (base, doubled per further window,
// at most max), then gets threshold attempts again. A correct password
// resets it. A window never turns into a permanent lock, so somebody who
// only knows the address can delay the owner's password logins by at most
// one window at a time but never lock them out.
//
// While a window runs every attempt is refused before the password is
// compared, the correct one included: if a correct password got in during the
// window, the answer would tell a guesser when they had found it and the window
// would not slow guessing at all.
//
// Rows are keyed by a keyed hash (code.key) of the normalised address, never
// by user: an address without an account is counted, refused and answered in
// exactly the same way as one with an account, and the table holds no
// address in clear.

// throttlePurpose keys the address hash.
const throttlePurpose = "login-throttle"

// throttleSettings are the WARDEND_LOGIN_LOCKOUT_* settings.
type throttleSettings struct {
	threshold  int
	base       time.Duration
	max        time.Duration
	reset      time.Duration
	maxEntries int
}

func loadThrottleSettings(cfg *config.Config) (throttleSettings, error) {
	r := config.NewReader(cfg.Lookup)
	s := throttleSettings{
		// Bounded at 100 consecutive failures before a window (NIST SP 800-63B-4, 3.2.2).
		threshold: r.Int("WARDEND_LOGIN_LOCKOUT_THRESHOLD", 5, 3, 100),
		base:      r.Duration("WARDEND_LOGIN_LOCKOUT_BASE", time.Minute, time.Second, time.Hour),
		// Never days: an outsider can keep an address in windows.
		max:        r.Duration("WARDEND_LOGIN_LOCKOUT_MAX", time.Hour, time.Second, 24*time.Hour),
		reset:      r.Duration("WARDEND_LOGIN_LOCKOUT_RESET", 24*time.Hour, time.Hour, 30*24*time.Hour),
		maxEntries: r.Int("WARDEND_LOGIN_LOCKOUT_MAX_ENTRIES", 100_000, 1000, 10_000_000),
	}
	if s.max < s.base {
		r.Fail("WARDEND_LOGIN_LOCKOUT_MAX", "must be at least WARDEND_LOGIN_LOCKOUT_BASE (%s), got %s", s.base, s.max)
	}
	if s.reset < s.max {
		r.Fail("WARDEND_LOGIN_LOCKOUT_RESET", "must be at least WARDEND_LOGIN_LOCKOUT_MAX (%s), got %s", s.max, s.reset)
	}
	return s, r.Err()
}

// PasswordThrottle is the persistent throttle of unauthenticated master
// password checks. Every endpoint that checks a master password for someone
// who is not logged in uses it: the password grant, the two-step recovery
// form and the e-mail code request of the login.
type PasswordThrottle struct {
	d *app.Deps
	s throttleSettings
}

// NewPasswordThrottle reads the WARDEND_LOGIN_LOCKOUT_* settings.
func NewPasswordThrottle(d *app.Deps) (*PasswordThrottle, error) {
	s, err := loadThrottleSettings(d.Config)
	if err != nil {
		return nil, err
	}
	return &PasswordThrottle{d: d, s: s}, nil
}

// PasswordAttempt is one counted check. The methods of a nil attempt do
// nothing, for paths that check no master password.
type PasswordAttempt struct {
	t   *PasswordThrottle
	key string
}

func (t *PasswordThrottle) addressKey(email string) string {
	return crypto.HashCode(t.d.CodeKey, throttlePurpose, store.NormalizeEmail(email))
}

// Begin counts one master password check of email BEFORE the password is
// compared. While a window runs, or when the attempts before the next window
// are spent, it counts nothing and returns refusal with RetryAfter set to
// the rest of the window; the caller answers that and checks nothing.
// Call it only for requests that will compare a password: malformed and
// rate-limited requests are refused before and never counted.
func (t *PasswordThrottle) Begin(ctx context.Context, email string, refusal *httpx.Error) (*PasswordAttempt, error) {
	d := t.d
	key := t.addressKey(email)
	now := d.Now()
	res, err := d.Store.BeginLoginAttempt(ctx, key, now, t.s.threshold, t.s.maxEntries)
	if err != nil {
		return nil, httpx.Internal(err)
	}
	switch res {
	case store.LoginAttemptAllowed:
		return &PasswordAttempt{t: t, key: key}, nil
	case store.LoginAttemptUntracked:
		d.Log.Warn("login throttle table full, attempt limited in memory only",
			"max_entries", t.s.maxEntries, "ip", httpx.ClientIPString(ctx))
		return nil, nil
	}
	// Attempts spent by a burst whose window nobody started yet: start it.
	if _, _, err := d.Store.LockLoginIfExhausted(ctx, key, now, t.s.threshold, t.s.base, t.s.max); err != nil {
		return nil, httpx.Internal(err)
	}
	until, err := d.Store.LoginLockedUntil(ctx, key, now)
	if err != nil {
		return nil, httpx.Internal(err)
	}
	e := *refusal
	if until != nil {
		e.RetryAfter = until.Sub(now)
	}
	return nil, &e
}

// Failed records that the password was wrong (or that the address has no
// account; u is nil then, and for accounts without a master password). When
// the failure spends the last attempt it starts a window; the first window
// since the last success is mailed to the owner, through d.MailUniformly so
// the request takes as long with an account as without.
func (a *PasswordAttempt) Failed(ctx context.Context, u *model.User) {
	if a == nil {
		return
	}
	d := a.t.d
	now := d.Now()
	until, number, err := d.Store.LockLoginIfExhausted(ctx, a.key, now, a.t.s.threshold, a.t.s.base, a.t.s.max)
	if err != nil {
		d.Log.Error("starting login window", "err", err)
		return
	}
	if until == nil {
		return
	}
	ip := httpx.ClientIPString(ctx)
	d.Log.Warn("password logins paused after repeated failures", "until", until.UTC(), "window", number, "ip", ip)
	if number != 1 {
		return
	}
	var to string
	var send func(context.Context) error // nil: no account, nothing to send
	if u != nil && u.HasMasterPassword() {
		to = u.Email
		send = func(ctx context.Context) error { return d.Mailer.SendLoginLockout(ctx, to, ip, now, *until) }
	}
	d.MailUniformly(ctx, "LoginLockout", to, send)
}

// Succeeded forgets the address's failures and windows after a correct
// password.
func (a *PasswordAttempt) Succeeded(ctx context.Context) error {
	if a == nil {
		return nil
	}
	if err := a.t.d.Store.ResetLoginFailures(ctx, a.key); err != nil {
		return httpx.Internal(err)
	}
	return nil
}

// cleanup forgets addresses idle for the reset period, so the table does not
// grow with addresses nobody tries any more.
func (t *PasswordThrottle) cleanup(ctx context.Context) error {
	n, err := t.d.Store.DeleteIdleLoginThrottles(ctx, t.d.Now().Add(-t.s.reset))
	if err == nil && n > 0 {
		t.d.Log.Debug("forgot idle login throttles", "rows", n)
	}
	return err
}
