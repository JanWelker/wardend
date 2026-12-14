// Package app defines Deps, the dependencies handed to every API module, and
// the interfaces and hooks through which modules cooperate without editing
// each other's code.
package app

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"time"

	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/clock"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/store"
)

// Files stores attachment, send and icon files. *storage.Files implements it.
type Files interface {
	Put(ctx context.Context, area storage.Area, name string, r io.Reader, maxSize int64) (int64, error)
	// Stage writes a file that takes its name only at Commit: for uploads
	// that are claimed in the database after the file is received.
	Stage(ctx context.Context, area storage.Area, name string, r io.Reader, maxSize int64) (*storage.Staged, error)
	// SweepStaging removes staging files left behind (see storage.StagingGrace).
	SweepStaging(ctx context.Context, grace time.Duration) (int, error)
	Open(area storage.Area, name string) (*os.File, int64, error)
	Size(area storage.Area, name string) (int64, error)
	Delete(area storage.Area, name string) error
	DeleteDir(area storage.Area, dir string) error
	// HasDir and the removal markers serve Removal and SweepRemovals.
	HasDir(area storage.Area, dir string) (bool, error)
	MarkRemoval(area storage.Area, dir string) error
	UnmarkRemoval(area storage.Area, dir string) error
	ListRemovals(area storage.Area) ([]storage.FileInfo, error)
}

// Limiters are the shared rate limiters. Keys are httpx.IPKey(ip) or
// "acct:"+email for per-account limits.
type Limiters struct {
	Login *httpx.Limiter // password/API-key login attempts, per IP
	// LoginFailures counts failed logins per (account, client IP) pair, so
	// an attacker who spends failures on a victim's account only blocks
	// themselves. Use LoginBlocked/LoginFailed rather than this directly.
	LoginFailures *httpx.Limiter
	// LoginAccountFailures is the brute-force backstop: failed logins per
	// account from every IP together, with a budget far above one IP's
	// (config LoginAccountRateLimit). A login from a device the account
	// already knows is exempt from it, so even a large distributed attack
	// does not lock the owner out of their existing devices.
	LoginAccountFailures *httpx.Limiter
	Unauth               *httpx.Limiter // prelogin, registration, password hint, other unauthenticated endpoints
	Admin                *httpx.Limiter // admin login
	TwoFactor            *httpx.Limiter // 2FA verification and code mails
	// MailRecipient and MailUnauth bound mails that anyone can trigger:
	// per kind and normalised recipient, and in total, per hour (see
	// Deps.MailUniformly).
	MailRecipient *httpx.Limiter
	MailUnauth    *httpx.Limiter
	// PasswordHash bounds server-side master password hashing (PBKDF2 with
	// the server iteration count) on authenticated endpoints, per user;
	// hashSlots bounds how many such hashes run at once. Use HashSlot.
	PasswordHash *httpx.Limiter
	hashSlots    chan struct{}
	// unauthHashSlots bounds master password hashing (and its dummy twin for
	// unknown accounts) on routes without an access token. Use
	// UnauthHashSlot or UnauthHashing.
	unauthHashSlots chan struct{}
}

// unauthHashWait is how long a request without an access token waits for a
// hashing slot before it is answered 503: long enough for a short burst of
// logins to queue, short enough that a flood is refused instead of piling
// up goroutines and memory.
const unauthHashWait = 2 * time.Second

// UnauthHashSlot must be taken before a route without an access token runs
// PBKDF2 on a submitted master password hash (password grant, registration,
// two-factor recovery, send-email-login). Per-IP buckets alone leave the
// CPU to whoever has many addresses; this cap bounds the work server-wide.
// It is a separate pool from HashSlot, so logged-in users confirming their
// password are not starved by unauthenticated load. When no slot frees up
// within unauthHashWait it answers 503 with Retry-After (httpx.Busy).
func (l *Limiters) UnauthHashSlot(ctx context.Context) (release func(), err error) {
	if l.unauthHashSlots == nil {
		return func() {}, nil
	}
	select {
	case l.unauthHashSlots <- struct{}{}:
		return func() { <-l.unauthHashSlots }, nil
	default:
	}
	t := time.NewTimer(unauthHashWait)
	defer t.Stop()
	select {
	case l.unauthHashSlots <- struct{}{}:
		return func() { <-l.unauthHashSlots }, nil
	case <-t.C:
		return nil, httpx.Busy()
	case <-ctx.Done():
		return nil, httpx.Busy()
	}
}

// UnauthHashing is middleware holding an UnauthHashSlot for the whole
// request, for routes whose work is essentially the hash.
func (l *Limiters) UnauthHashing() httpx.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			release, err := l.UnauthHashSlot(r.Context())
			if err != nil {
				httpx.WriteError(w, r, nil, err)
				return
			}
			defer release()
			next.ServeHTTP(w, r)
		})
	}
}

// UnauthHashConcurrency is the size of the unauthenticated hashing pool for
// a configured value (0: the number of CPUs).
func UnauthHashConcurrency(configured int) int {
	if configured > 0 {
		return configured
	}
	return max(2, runtime.GOMAXPROCS(0))
}

// HashSlot must be taken before an authenticated endpoint hashes a
// submitted master password hash: a stolen access token could otherwise
// make the server run PBKDF2 at full CPU in a loop. It charges the user's
// budget, then waits (bounded by ctx) for one of the global slots. Call
// release when the hashing is done.
func (l *Limiters) HashSlot(ctx context.Context, userID string) (release func(), err error) {
	if l.PasswordHash != nil && !l.PasswordHash.Allow("hash:"+userID) {
		return nil, httpx.TooManyRequests()
	}
	if l.hashSlots == nil {
		return func() {}, nil
	}
	select {
	case l.hashSlots <- struct{}{}:
		return func() { <-l.hashSlots }, nil
	case <-ctx.Done():
		return nil, httpx.TooManyRequests()
	}
}

// NewLimiters builds the limiters from config.
func NewLimiters(cfg *config.Config, clk clock.Clock) *Limiters {
	mk := func(r config.RateLimit) *httpx.Limiter {
		return httpx.NewLimiter(r.PerMinute, r.Burst, cfg.RateLimitMaxKeys, clk.Now)
	}
	perHour := func(n int) *httpx.Limiter {
		return httpx.NewLimiter(float64(n)/60, n, cfg.RateLimitMaxKeys, clk.Now)
	}
	return &Limiters{
		Login:                mk(cfg.LoginRateLimit),
		LoginFailures:        mk(cfg.LoginRateLimit),
		LoginAccountFailures: mk(cfg.LoginAccountRateLimit),
		Unauth:               mk(cfg.UnauthRateLimit),
		Admin:                mk(cfg.AdminRateLimit),
		TwoFactor:            mk(cfg.TwoFactorRateLimit),
		MailRecipient:        perHour(cfg.MailPerRecipientPerHour),
		MailUnauth:           perHour(cfg.MailUnauthPerHour),
		// Legitimate use is a few password confirmations per minute.
		PasswordHash:    httpx.NewLimiter(10, 20, cfg.RateLimitMaxKeys, clk.Now),
		hashSlots:       make(chan struct{}, max(2, runtime.GOMAXPROCS(0))),
		unauthHashSlots: make(chan struct{}, UnauthHashConcurrency(cfg.UnauthHashConcurrency)),
	}
}

func pairKey(acct string, ip netip.Addr) string { return acct + "|" + httpx.IPKey(ip) }

// LoginBlocked reports whether a first-factor attempt on acct ("acct:"+email
// or "acct:"+userID) from ip must be refused before any secret is checked:
// when this (account, IP) pair spent its failure budget, or when the account
// as a whole hit the global backstop and the request does not come from a
// device the account already knows (knownDevice).
func (l *Limiters) LoginBlocked(acct string, ip netip.Addr, knownDevice bool) bool {
	if l.LoginFailures.Blocked(pairKey(acct, ip)) {
		return true
	}
	return !knownDevice && l.LoginAccountFailures.Blocked(acct)
}

// LoginAttempt is LoginBlocked and LoginFailed for endpoints that verify a
// first-factor secret: it charges the attempt BEFORE the secret is checked, so
// parallel guesses cannot all pass a "blocked?" test ahead of the first
// failure. It reports false (charging nothing) when the attempt must be
// refused. The caller calls refund when the secret turned out correct, so only
// failures stay charged.
func (l *Limiters) LoginAttempt(acct string, ip netip.Addr, knownDevice bool) (refund func(), ok bool) {
	pair := pairKey(acct, ip)
	if !l.LoginFailures.Allow(pair) {
		return nil, false
	}
	chargedAcct := l.LoginAccountFailures.Allow(acct)
	if !chargedAcct && !knownDevice {
		l.LoginFailures.Refund(pair)
		return nil, false
	}
	return func() {
		l.LoginFailures.Refund(pair)
		if chargedAcct {
			l.LoginAccountFailures.Refund(acct)
		}
	}, true
}

// LoginFailed charges one failed first-factor attempt to the pair and to the
// account backstop.
func (l *Limiters) LoginFailed(acct string, ip netip.Addr) {
	l.LoginFailures.Allow(pairKey(acct, ip))
	l.LoginAccountFailures.Allow(acct)
}

// Deps is handed to every module's Register.
type Deps struct {
	Config *config.Config
	Store  *store.Store
	Auth   *auth.Auth
	// CodeKey keys crypto.HashCode for low-entropy codes (mailed 2FA codes,
	// OTPs, access codes). Loaded from the data dir, never in the database.
	CodeKey crypto.CodeKey
	Log     *slog.Logger
	Clock   clock.Clock
	Mailer  Mailer
	// KeepMailer is set when the embedder injected Mailer (tests record
	// mails this way): the mail module then validates its SMTP settings but
	// does not replace the injected mailer, so modules run with "mail
	// enabled" semantics (Config.MailEnabled) and tests still read the mails.
	KeepMailer bool
	Notifier   Notifier
	// Push registers mobile devices with the push relay; nil means off
	// (use PushDevices).
	Push  DevicePush
	Files Files
	// OtherInstance reports another wardend instance on the same data
	// directory or database ("" when none was found; nil when not checked).
	OtherInstance func() string
	Limits        *Limiters
	Hooks         *Hooks
	Jobs          *Jobs
}

// Now returns the current time from the injectable clock.
func (d *Deps) Now() time.Time { return d.Clock.Now() }

// RequireAuth is the middleware that authenticates API requests with the
// bearer access token. Use auth.User(ctx) / auth.Device(ctx) in handlers.
func (d *Deps) RequireAuth() httpx.Middleware { return d.Auth.Require(d.Store, d.Log) }

// EmailVerified reports whether u counts as verified for clients: always
// when mail is off (nobody could verify), otherwise when verified_at is set.
func (d *Deps) EmailVerified(u *model.User) bool {
	return !d.Config.MailEnabled() || u.VerifiedAt != nil
}

// ClientIP returns the resolved client IP of r as a string.
func ClientIP(r *http.Request) string { return httpx.ClientIPString(r.Context()) }
