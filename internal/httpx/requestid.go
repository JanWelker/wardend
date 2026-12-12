package httpx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

// RequestIDHeader carries the request ID in the response, and in the
// request when a trusted proxy already assigned one.
const RequestIDHeader = "X-Request-Id"

type requestIDKey struct{}

// RequestID returns the ID of the request ctx belongs to, or "".
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// RequestID gives every request an ID for the "request" and "request error"
// log lines and the X-Request-Id response header, so an operator can join
// the two lines and a user can quote the ID. An ID sent by the client is
// taken only from a trusted proxy (the same WARDEND_TRUSTED_PROXIES rule as
// the client IP header) and only when it is short and plain, so a client
// cannot forge log entries or tie its requests to someone else's ID; any
// other request gets a fresh random one.
func (p *IPResolver) RequestID() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := ""
			if peer := parseRemoteAddr(r.RemoteAddr); peer.IsValid() && p.trusted(peer) {
				if v := r.Header.Values(RequestIDHeader); len(v) > 0 && validRequestID(v[len(v)-1]) {
					id = v[len(v)-1]
				}
			}
			if id == "" {
				id = newRequestID()
			}
			w.Header().Set(RequestIDHeader, id)
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id)))
		})
	}
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails on supported platforms
	return hex.EncodeToString(b[:])
}

// validRequestID accepts 1 to 64 characters of letters, digits, '-', '_' and
// '.', which covers UUIDs and the IDs common proxies generate.
func validRequestID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}
