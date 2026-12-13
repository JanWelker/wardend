package httpx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"regexp"
	"strings"
)

// logSafeReplacer removes the characters that let a request-supplied value
// forge or split a log line.
var logSafeReplacer = strings.NewReplacer("\r", "", "\n", "")

// LogSafe strips CR and LF from a request-supplied value before it is logged,
// so a client cannot inject extra log lines.
func LogSafe(s string) string { return logSafeReplacer.Replace(s) }

// routeInfo is filled by Router.ServeHTTP once the mux has picked a route, so
// middleware outside the router (Logging, Recover) can log the route pattern
// ("GET /icons/{domain}/icon.png") instead of the request path, which carries
// vault sites, Send access ids and similar values.
type routeInfo struct {
	pattern string
	user    string // id of the authenticated or identified account, for the access line
}

type routeKey struct{}

func withRouteInfo(ctx context.Context) (context.Context, *routeInfo) {
	if ri, ok := ctx.Value(routeKey{}).(*routeInfo); ok {
		return ctx, ri
	}
	ri := &routeInfo{}
	return context.WithValue(ctx, routeKey{}, ri), ri
}

// SetLogUser records the id of the account a request acts for, once known, so
// the access line and the security events of the request carry it. Never
// pass an address or anything else request-supplied.
func SetLogUser(ctx context.Context, id string) {
	if ri, ok := ctx.Value(routeKey{}).(*routeInfo); ok {
		ri.user = id
	}
}

// LogUser returns the id recorded by SetLogUser, or "".
func LogUser(ctx context.Context) string {
	if ri, ok := ctx.Value(routeKey{}).(*routeInfo); ok {
		return ri.user
	}
	return ""
}

// RouteOf returns the matched route pattern for logging, never the path.
// Inside a handler the pattern is on the request; outside it comes from the
// recorder that Router.ServeHTTP fills. A request no route matched is
// "unmatched".
func RouteOf(r *http.Request) string {
	if r.Pattern != "" {
		return r.Pattern
	}
	if ri, ok := r.Context().Value(routeKey{}).(*routeInfo); ok && ri.pattern != "" {
		return ri.pattern
	}
	return "unmatched"
}

var emailRe = regexp.MustCompile(`[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+`)

// LogErr returns the text of err for a log line: CR and LF removed, file
// names dropped from path errors (icon cache files are named after the
// domain) and e-mail addresses replaced, since SMTP servers echo the
// recipient in their replies.
func LogErr(err error) string {
	if err == nil {
		return ""
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return emailRe.ReplaceAllString(LogSafe(err.Error()), "<email>")
}

// HashForLog returns a short one-way tag for a sensitive value (an e-mail
// address) so log lines about the same value can be matched without the
// value being in the log.
func HashForLog(v string) string {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(v))))
	return hex.EncodeToString(h[:4])
}
