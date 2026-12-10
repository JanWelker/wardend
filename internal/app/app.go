// Package app defines Deps, the dependencies handed to every API module, and
// the interfaces and hooks through which modules cooperate without editing
// each other's code.
package app

import (
	"context"
	"io"
	"log/slog"
	"net/http"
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
	// LoginFailures counts failed logins per account ("acct:"+email or
	// "acct:"+userID). Only failures are charged and its budget is three times
	// the per-IP one, so a single IP can never lock a victim out by spending
	// its own allowance on the victim's email; a distributed guess at one
	// account is still capped.
	LoginFailures *httpx.Limiter
	Unauth        *httpx.Limiter // prelogin, registration, password hint, other unauthenticated endpoints
	Admin         *httpx.Limiter // admin login
	TwoFactor     *httpx.Limiter // 2FA verification and code mails
}

// NewLimiters builds the limiters from config.
func NewLimiters(cfg *config.Config, clk clock.Clock) *Limiters {
	mk := func(r config.RateLimit) *httpx.Limiter {
		return httpx.NewLimiter(r.PerMinute, r.Burst, cfg.RateLimitMaxKeys, clk.Now)
	}
	return &Limiters{
		Login: mk(cfg.LoginRateLimit),
		LoginFailures: httpx.NewLimiter(3*cfg.LoginRateLimit.PerMinute, 3*cfg.LoginRateLimit.Burst,
			cfg.RateLimitMaxKeys, clk.Now),
		Unauth:    mk(cfg.UnauthRateLimit),
		Admin:     mk(cfg.AdminRateLimit),
		TwoFactor: mk(cfg.TwoFactorRateLimit),
	}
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
	Clock  clock.Clock
	Mailer Mailer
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
