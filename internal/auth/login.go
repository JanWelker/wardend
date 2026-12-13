package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Auth methods and their OAuth scopes.
const (
	MethodPassword   = "password"
	MethodUserAPIKey = "userapikey"
	MethodOrgAPIKey  = "orgapikey"
	MethodWebAuthn   = "webauthn"
	MethodSSO        = "sso" // authorization_code grant (internal/api/sso)

	ScopePassword = "api offline_access" //nolint:gosec // G101: an OAuth scope string, not a credential
	ScopeAPI      = "api"
	ScopeOrgAPI   = "api.organization"
)

// ScopeFor returns the scope string of an auth method.
func ScopeFor(method string) string {
	switch method {
	case MethodUserAPIKey:
		return ScopeAPI
	case MethodOrgAPIKey:
		return ScopeOrgAPI
	default:
		return ScopePassword
	}
}

// LoginClaims are the access token claims, shaped like the official server's
// so clients can decode them (they read sub, email, name, premium,
// email_verified, amr and device).
type LoginClaims struct {
	Base
	Premium       bool     `json:"premium"`
	Name          string   `json:"name"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	SecurityStamp string   `json:"sstamp"`
	Device        string   `json:"device"`
	DeviceType    string   `json:"devicetype"`
	ClientID      string   `json:"client_id"`
	Scope         []string `json:"scope"`
	AMR           []string `json:"amr"`
}

// AccessToken is an issued access token.
type AccessToken struct {
	Token     string
	ExpiresIn int64 // seconds
}

// IssueAccessToken returns an access token for user on device.
// emailVerified is passed in because it depends on server mail settings.
func (a *Auth) IssueAccessToken(u *model.User, d *model.Device, method, clientID string, emailVerified bool, ttl time.Duration) (AccessToken, error) {
	if clientID == "" {
		clientID = "undefined"
	}
	c := &LoginClaims{
		Premium:       true,
		Name:          u.Name,
		Email:         u.Email,
		EmailVerified: emailVerified,
		SecurityStamp: u.SecurityStamp,
		Device:        d.ID,
		DeviceType:    model.DeviceTypeName(d.Type),
		ClientID:      clientID,
		Scope:         strings.Fields(ScopeFor(method)),
		AMR:           []string{"Application"},
	}
	c.Subject = u.ID
	tok, err := a.Sign(KindLogin, c, ttl)
	if err != nil {
		return AccessToken{}, err
	}
	return AccessToken{Token: tok, ExpiresIn: int64(ttl.Seconds())}, nil
}

// NewRefreshToken returns a new opaque refresh token and the hash to store.
// Refresh tokens are random, not JWTs: they are only ever checked against the
// stored hash, so there is nothing to gain from making them self-describing.
func NewRefreshToken() (token, hash string) {
	token = crypto.RandomToken(48)
	return token, crypto.HashToken(token)
}

// Identity is the authenticated principal of a request.
type Identity struct {
	User   *model.User
	Device *model.Device
	Claims *LoginClaims
}

type ctxKey int

const ctxIdentity ctxKey = iota

// WithIdentity returns ctx carrying id.
func WithIdentity(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, ctxIdentity, id)
}

// FromContext returns the identity set by Require, or nil.
func FromContext(ctx context.Context) *Identity {
	id, _ := ctx.Value(ctxIdentity).(*Identity)
	return id
}

// User returns the authenticated user. It panics when the route is not behind
// Require, which is a programming error caught by tests.
func User(ctx context.Context) *model.User { return mustIdentity(ctx).User }

// Device returns the authenticated device.
func Device(ctx context.Context) *model.Device { return mustIdentity(ctx).Device }

func mustIdentity(ctx context.Context) *Identity {
	id := FromContext(ctx)
	if id == nil {
		panic("auth: no identity in context; route is missing auth.Require")
	}
	return id
}

// ErrUnauthenticated is returned by Authenticate for any failure.
var ErrUnauthenticated = errors.New("unauthenticated")

// failure is the error of a token that failed a check after its signature
// verified: it names the account the token was issued to (an id the server
// signed, safe to log) and a short reason for the log.
type failure struct {
	user, reason string
	err          error
}

func (f *failure) Error() string { return f.err.Error() }
func (f *failure) Unwrap() error { return f.err }

func failed(user, reason string, err error) error {
	return &failure{user: user, reason: reason, err: fmt.Errorf("%w: %w", ErrUnauthenticated, err)}
}

// failureOf returns the account id and the reason of a failed check.
func failureOf(err error) (user, reason string) {
	var f *failure
	if errors.As(err, &f) {
		return f.user, f.reason
	}
	return "", "token"
}

// Authenticate verifies an access token and loads its user and device. It
// fails when the token is invalid or expired, the device was removed, the
// user is disabled, or the security stamp changed since the token was
// issued. Websocket handlers that receive the token in a query parameter
// call it directly.
func (a *Auth) Authenticate(ctx context.Context, st *store.Store, token string) (*Identity, error) {
	c := &LoginClaims{}
	if err := a.Verify(KindLogin, token, c); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}
	if c.Subject == "" || c.Device == "" {
		return nil, fmt.Errorf("%w: missing subject or device", ErrUnauthenticated)
	}
	u, err := st.GetUser(ctx, c.Subject)
	if err != nil {
		return nil, failed(c.Subject, "user", fmt.Errorf("user: %w", err))
	}
	if !u.Enabled {
		return nil, failed(u.ID, "disabled", errors.New("user disabled"))
	}
	if !crypto.ConstantTimeEqual(u.SecurityStamp, c.SecurityStamp) {
		return nil, failed(u.ID, "stamp", errors.New("security stamp changed"))
	}
	d, err := st.GetDevice(ctx, c.Device, u.ID)
	if err != nil {
		return nil, failed(u.ID, "device", fmt.Errorf("device: %w", err))
	}
	return &Identity{User: u, Device: d, Claims: c}, nil
}

// BearerToken extracts the token of an "Authorization: Bearer <token>" header.
func BearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// Require is middleware that authenticates the request with the bearer token
// and stores the Identity in the context. Failures are a generic 401.
//
// Organization role guards are built on top of it in the orgs module: a
// middleware that reads auth.User(ctx), loads the membership for the
// {orgId} path value and checks the role.
//
// A failed check is logged at info with the route, the client address, a short
// reason and, when the token was a valid one for an account, its id; at most
// a few lines a minute, so a flood of bad tokens cannot fill the log (the
// access line of each request is always written). The token and the error
// text are never logged above debug.
func (a *Auth) Require(st *store.Store, log *slog.Logger) httpx.Middleware {
	failures := httpx.NewLogThrottle(10, time.Minute)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, err := a.Authenticate(r.Context(), st, BearerToken(r))
			if err != nil {
				if log != nil {
					user, reason := failureOf(err)
					httpx.SetLogUser(r.Context(), user)
					attrs := []any{"route", httpx.RouteOf(r), "ip", httpx.ClientIPString(r.Context()), "reason", reason}
					if user != "" {
						attrs = append(attrs, "user", user)
					}
					failures.Log(r.Context(), log, slog.LevelInfo, "token check failed", attrs...)
					log.Debug("authentication failed", "path", r.URL.Path, "err", err.Error())
				}
				httpx.WriteError(w, r, nil, httpx.Unauthorized("Unauthorized."))
				return
			}
			httpx.SetLogUser(r.Context(), id.User.ID)
			next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
		})
	}
}
