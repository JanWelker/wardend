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
	Open(area storage.Area, name string) (*os.File, int64, error)
	Size(area storage.Area, name string) (int64, error)
	Delete(area storage.Area, name string) error
	DeleteDir(area storage.Area, dir string) error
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
	Files      Files
	Limits     *Limiters
	Hooks      *Hooks
	Jobs       *Jobs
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
