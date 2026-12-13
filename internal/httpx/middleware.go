package httpx

import (
	"bufio"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"time"
)

// Recover turns a panic in a handler into a logged 500.
func Recover(log *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, _ := withRouteInfo(r.Context())
			r = r.WithContext(ctx)
			defer func() {
				if v := recover(); v != nil {
					if e, ok := v.(error); ok && errors.Is(e, http.ErrAbortHandler) {
						panic(v)
					}
					log.Error("panic in handler", "method", r.Method, "route", RouteOf(r),
						"req_id", RequestID(ctx), "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
					WriteError(w, r, nil, Internal(errors.New("panic")))
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// statusWriter records the status code and bytes written. It forwards
// Flush/Hijack through Unwrap so http.ResponseController and websocket
// upgrades keep working.
type statusWriter struct {
	http.ResponseWriter
	status      int
	bytes       int64
	wroteHeader bool
	beforeWrite func(status int)
}

func (s *statusWriter) WriteHeader(code int) {
	if s.wroteHeader {
		return
	}
	s.wroteHeader = true
	s.status = code
	if s.beforeWrite != nil {
		s.beforeWrite(code)
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if !s.wroteHeader {
		s.WriteHeader(http.StatusOK)
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// Flush implements http.Flusher.
func (s *statusWriter) Flush() {
	if !s.wroteHeader {
		s.WriteHeader(http.StatusOK)
	}
	http.NewResponseController(s.ResponseWriter).Flush()
}

// Hijack implements http.Hijacker for websocket upgrades.
func (s *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if !s.wroteHeader {
		s.status = http.StatusSwitchingProtocols
		s.wroteHeader = true
	}
	return http.NewResponseController(s.ResponseWriter).Hijack()
}

// refusalLogBurst is how many rate-limit refusals per minute get a line of
// their own (the access line of each is always written).
const refusalLogBurst = 10

// Logging logs one line per request: method, route pattern, status, size,
// duration and client IP. The path is logged only at debug level: it carries
// the sites in users' vaults (/icons/<domain>/...), Send access ids and other
// per-user values, and together with the IP the info log would list them per
// client. The query string (tokens), bodies and headers are never logged.
func Logging(log *slog.Logger) Middleware {
	refusals := NewLogThrottle(refusalLogBurst, time.Minute)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ctx, ri := withRouteInfo(r.Context())
			r = r.WithContext(ctx)
			sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(sw, r)
			if r.Method == http.MethodOptions {
				return
			}
			lvl := slog.LevelInfo
			if strings.HasPrefix(r.URL.Path, "/alive") || isStaticPath(r.URL.Path) {
				lvl = slog.LevelDebug
			}
			route := ri.pattern
			if route == "" {
				route = "unmatched"
			}
			attrs := []any{"method", r.Method, "route", route, "status", sw.status,
				"bytes", sw.bytes, "duration_ms", time.Since(start).Milliseconds(), "ip", ClientIPString(ctx),
				"req_id", RequestID(ctx)}
			attrs = append(attrs, userAttr(ri.user)...)
			if log.Enabled(ctx, slog.LevelDebug) {
				attrs = append(attrs, "path", LogSafe(r.URL.Path))
			}
			log.Log(ctx, lvl, "request", attrs...)
			if sw.status == http.StatusTooManyRequests {
				// A refusal by a rate limit is a security event of its own, on
				// by default, but a flood of them must not fill the log.
				refusals.Log(ctx, log, slog.LevelWarn, "rate limit refused a request",
					append([]any{"route", route, "ip", ClientIPString(ctx), "req_id", RequestID(ctx)}, userAttr(ri.user)...)...)
			}
		})
	}
}

// userAttr is the "user" attribute of a log line, or nothing when the account
// is not known.
func userAttr(id string) []any {
	if id == "" {
		return nil
	}
	return []any{"user", id}
}

func isStaticPath(p string) bool {
	for _, pre := range []string{"/api/", "/identity/", "/admin", "/notifications/", "/events/", "/icons/", "/attachments/"} {
		if strings.HasPrefix(p, pre) {
			return false
		}
	}
	return true
}

// HeaderOptions configure SecurityHeaders.
type HeaderOptions struct {
	HTTPS                  bool
	AllowedIframeAncestors string // extra CSP frame-ancestors sources
	AllowedConnectSrc      string // extra CSP connect-src sources
	IconServiceCSP         string // extra img-src sources for an external icon service
}

// OfficialFrameAncestors are the browser extensions (Chrome, Edge, Firefox)
// that embed the web vault and its connector pages.
const OfficialFrameAncestors = "chrome-extension://nngceckbapebfimnlniiiahkandclblb " +
	"chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh moz-extension://*"

// CSP returns the Content-Security-Policy for HTML/API responses. It follows
// the policy the web vault needs: own scripts and WASM only, inline styles
// (Angular requires them), frames only for Duo, and connect-src for the
// password breach, 2FA directory and email forwarder services the web vault
// calls. frame-ancestors allows the official browser extensions to embed it.
func (o HeaderOptions) CSP() string {
	parts := []string{
		"default-src 'none'",
		"font-src 'self'",
		"manifest-src 'self'",
		"base-uri 'none'",
		"form-action 'self'",
		"media-src 'self'",
		"object-src 'self' blob:",
		"script-src 'self' 'wasm-unsafe-eval'",
		"style-src 'self' 'unsafe-inline'",
		"child-src 'self' https://*.duosecurity.com https://*.duofederal.com",
		"frame-src 'self' https://*.duosecurity.com https://*.duofederal.com",
		strings.TrimSpace("frame-ancestors 'self' " + OfficialFrameAncestors + " " + o.AllowedIframeAncestors),
		strings.TrimSpace("img-src 'self' data: https://haveibeenpwned.com " + o.IconServiceCSP),
		strings.TrimSpace("connect-src 'self' https://api.pwnedpasswords.com https://api.2fa.directory " +
			"https://app.simplelogin.io/api/ https://app.addy.io/api/ https://api.fastmail.com/ " +
			"https://api.forwardemail.net " + o.AllowedConnectSrc),
	}
	return strings.Join(parts, "; ")
}

// imageCSP is used for image responses, mainly SVG icons, which must never
// run scripts.
const imageCSP = "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'none'; frame-src 'none'; object-src 'none'; sandbox"

const permissionsPolicy = "accelerometer=(), ambient-light-sensor=(), autoplay=(), battery=(), camera=(), " +
	"display-capture=(), document-domain=(), encrypted-media=(), execution-while-not-rendered=(), " +
	"execution-while-out-of-viewport=(), fullscreen=(), geolocation=(), gyroscope=(), keyboard-map=(), " +
	"magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), screen-wake-lock=(), " +
	"sync-xhr=(), usb=(), web-share=(), xr-spatial-tracking=()"

// SecurityHeaders sets the security headers on every response. Defaults are
// set before the handler runs, so a handler may override or delete one (the
// web module replaces CSP/X-Frame-Options on *connector.html with a
// per-page policy). Just before the status is written, image responses get the strict
// image CSP and no Cross-Origin-Resource-Policy (desktop clients load icons
// cross-origin), and responses without Cache-Control get "no-store".
func SecurityHeaders(o HeaderOptions) Middleware {
	csp := o.CSP()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Permissions-Policy", permissionsPolicy)
			h.Set("Referrer-Policy", "same-origin")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Robots-Tag", "noindex, nofollow")
			h.Set("X-XSS-Protection", "0") // the legacy filter is itself an XS-leak vector
			h.Set("X-Frame-Options", "SAMEORIGIN")
			h.Set("Content-Security-Policy", csp)
			h.Set("Cross-Origin-Resource-Policy", "same-origin")
			if o.HTTPS {
				// No includeSubDomains/preload: other services on sibling
				// subdomains are not ours to pin.
				h.Set("Strict-Transport-Security", "max-age=31536000")
			}
			sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
			sw.beforeWrite = func(status int) {
				if status == http.StatusSwitchingProtocols {
					// Extra headers on websocket upgrades confuse some proxies.
					h.Del("X-Frame-Options")
					h.Del("X-Content-Type-Options")
					h.Del("Permissions-Policy")
					return
				}
				if strings.HasPrefix(h.Get("Content-Type"), "image/") {
					h.Del("Cross-Origin-Resource-Policy")
					if h.Get("Content-Security-Policy") != "" {
						h.Set("Content-Security-Policy", imageCSP)
					}
				}
				// Documents get their own browsing context group. Nothing the
				// server serves relies on window.opener across origins: the
				// web vault opens other sites with noopener, the SSO, Duo and
				// WebAuthn connector pages report back through the redirect,
				// BroadcastChannel (same-origin, unaffected by COOP) or
				// content scripts of the browser extensions, and connector
				// pages shown in an iframe are not top-level documents, which
				// is all COOP applies to.
				if strings.HasPrefix(h.Get("Content-Type"), "text/html") && h.Get("Cross-Origin-Opener-Policy") == "" {
					h.Set("Cross-Origin-Opener-Policy", "same-origin")
				}
				if h.Get("Cache-Control") == "" {
					h.Set("Cache-Control", "no-cache, no-store, max-age=0")
				}
			}
			next.ServeHTTP(sw, r)
		})
	}
}

// CORSOptions configure CORS.
type CORSOptions struct {
	// DomainOrigin is the server's own origin (scheme://host[:port]).
	DomainOrigin string
}

// CORS answers preflight requests and sets Access-Control-Allow-Origin for
// the origins official clients use (the list of upstream's
// CoreHelpers.IsCorsOriginAllowed): the web vault itself, the Safari
// extension ("file://") and the desktop app ("bw-desktop-file://bundle").
// Allowed origins also get Access-Control-Allow-Credentials on every response.
// Browser extensions use host permissions and need no CORS. Any other origin
// gets no CORS headers, so browsers block it.
func CORS(o CORSOptions) Middleware {
	allowed := map[string]bool{o.DomainOrigin: true, "file://": true, "bw-desktop-file://bundle": true}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			ok := origin != "" && allowed[origin]
			h := w.Header()
			h.Add("Vary", "Origin")
			if ok {
				// As upstream (ASP.NET AllowCredentials), the origin and the
				// credentials flag go on actual responses too, not only on
				// preflights: a credentialed fetch from the desktop or Safari
				// renderer rejects a response without them. The origin is
				// echoed only after the exact match above, never "*".
				h.Set("Access-Control-Allow-Origin", origin)
				h.Set("Access-Control-Allow-Credentials", "true")
			}
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				if ok {
					h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, PATCH, OPTIONS")
					if rh := r.Header.Get("Access-Control-Request-Headers"); rh != "" && isTokenList(rh) {
						h.Set("Access-Control-Allow-Headers", rh)
					}
					h.Set("Access-Control-Max-Age", "600")
				}
				h.Set("Content-Type", "text/plain")
				h.Set("Content-Length", "0")
				w.WriteHeader(http.StatusOK)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// isTokenList reports whether s is a comma separated list of header names,
// so a reflected value cannot inject anything else.
func isTokenList(s string) bool {
	if len(s) > 1024 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == ',', c == ' ':
		default:
			return false
		}
	}
	return true
}

// Chain applies mw to h, outermost first.
func Chain(h http.Handler, mw ...Middleware) http.Handler {
	for i := len(mw) - 1; i >= 0; i-- {
		h = mw[i](h)
	}
	return h
}
