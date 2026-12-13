package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"syscall"
	"time"

	"github.com/JanWelker/wardend/internal/db"
)

// Error is an error with a client-facing message and HTTP status. Handlers
// return it (or any error; non-*Error errors become a generic 500).
//
// Message is shown to the client and must not contain secrets or internal
// details. Err is logged only.
type Error struct {
	Status  int
	Message string
	// Err is the underlying cause, logged but never sent to the client.
	Err error
	// Body, when set, is written as-is (JSON) instead of the standard shape.
	// The identity endpoint uses it for OAuth-style errors.
	Body any
	// Compact selects the smaller error shape some newer endpoints use.
	Compact bool
	// RetryAfter, when positive, is sent as the Retry-After header (whole
	// seconds, rounded up).
	RetryAfter time.Duration
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%d %s: %v", e.Status, e.Message, e.Err)
	}
	return fmt.Sprintf("%d %s", e.Status, e.Message)
}

func (e *Error) Unwrap() error { return e.Err }

// Errorf returns an *Error with status and a client message.
func Errorf(status int, format string, args ...any) *Error {
	return &Error{Status: status, Message: fmt.Sprintf(format, args...)}
}

// BadRequest returns a 400 with msg.
func BadRequest(msg string) *Error { return &Error{Status: http.StatusBadRequest, Message: msg} }

// Unauthorized returns a 401.
func Unauthorized(msg string) *Error { return &Error{Status: http.StatusUnauthorized, Message: msg} }

// Forbidden returns a 403.
func Forbidden(msg string) *Error { return &Error{Status: http.StatusForbidden, Message: msg} }

// NotFound returns a 404. Use it also when the object exists but belongs to
// someone else, so existence is not revealed.
func NotFound(msg string) *Error {
	if msg == "" {
		msg = "Resource not found."
	}
	return &Error{Status: http.StatusNotFound, Message: msg}
}

// TooManyRequests returns a 429.
func TooManyRequests() *Error {
	return &Error{Status: http.StatusTooManyRequests, Message: "Too many requests, try again later."}
}

// Busy returns a 503 with Retry-After: the server is at a capacity limit
// that is not the client's own (a shared concurrency cap), so the client
// may try again shortly.
func Busy() *Error {
	return &Error{Status: http.StatusServiceUnavailable, Message: "The server is busy, try again later.", RetryAfter: time.Second}
}

// Internal wraps err as a generic 500.
func Internal(err error) *Error {
	return &Error{Status: http.StatusInternalServerError, Message: "An internal error occurred.", Err: err}
}

// NotImplemented returns a 501.
func NotImplemented() *Error {
	return &Error{Status: http.StatusNotImplemented, Message: "Not implemented."}
}

// IdentityError returns an OAuth-style error for /identity/connect/token:
//
//	{"error": code, "error_description": desc, "ErrorModel": {"Message": msg, "Object": "error"}}
//
// Clients show ErrorModel.Message and log out on "invalid_grant" during refresh.
func IdentityError(status int, code, msg string) *Error {
	return &Error{Status: status, Message: msg, Body: map[string]any{
		"error":             code,
		"error_description": msg,
		"ErrorModel":        map[string]any{"Message": msg, "Object": "error"},
	}}
}

// WithErr attaches a cause for logging.
func (e *Error) WithErr(err error) *Error {
	c := *e
	c.Err = err
	return &c
}

// apiErrorBody is the default Bitwarden error shape.
func apiErrorBody(msg string) map[string]any {
	return map[string]any{
		"message":               msg,
		"validationErrors":      map[string][]string{"": {msg}},
		"errorModel":            map[string]any{"message": msg, "object": "error"},
		"error":                 "",
		"error_description":     "",
		"exceptionMessage":      nil,
		"exceptionStackTrace":   nil,
		"innerExceptionMessage": nil,
		"object":                "error",
	}
}

func compactErrorBody(msg string) map[string]any {
	return map[string]any{
		"message":               msg,
		"validationErrors":      nil,
		"exceptionMessage":      nil,
		"exceptionStackTrace":   nil,
		"innerExceptionMessage": nil,
		"object":                "error",
	}
}

// StatusClientClosedRequest is what the access log shows for a request the
// client abandoned (nginx's convention); it never reaches a client.
const StatusClientClosedRequest = 499

// ClientGone reports whether err only says that the client went away: the
// connection broke while writing, or the request's own context ended (the
// server cancels it when the client disconnects; no middleware puts a
// deadline on it). A deadline of a context the server derived itself, while
// the request context is still live, is a server-side timeout and stays an
// error.
func ClientGone(r *http.Request, err error) bool {
	if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	return (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) && r.Context().Err() != nil
}

// WriteError writes err to w in the Bitwarden error shape and logs it.
func WriteError(w http.ResponseWriter, r *http.Request, log *slog.Logger, err error) {
	if ClientGone(r, err) {
		// Not a server error: a mobile client dropping mid-sync must not
		// page anyone or hide real errors. Nobody reads an answer; the
		// status only marks the access line.
		if log != nil {
			log.DebugContext(r.Context(), "request ended by the client", "method", r.Method, "route", RouteOf(r),
				"err", LogErr(err), "req_id", RequestID(r.Context()))
		}
		w.WriteHeader(StatusClientClosedRequest)
		return
	}
	var he *Error
	if !errors.As(err, &he) {
		he = Internal(err)
	}
	if he.Status >= 500 && errors.Is(err, db.ErrUnstorableText) {
		// Client text PostgreSQL cannot hold that got past the decoders
		// (a header, a multipart field): the client's fault, not ours.
		he = errUnstorable().WithErr(err)
	}
	if log != nil {
		lvl := slog.LevelDebug
		if he.Status >= 500 {
			lvl = slog.LevelError
		} else if he.Err != nil {
			lvl = slog.LevelInfo
		}
		attrs := []any{"status", he.Status, "method", r.Method, "route", RouteOf(r), "msg", he.Message,
			"req_id", RequestID(r.Context())}
		if he.Err != nil {
			attrs = append(attrs, "err", LogErr(he.Err))
		}
		if ip, ok := ClientIP(r.Context()); ok {
			attrs = append(attrs, "ip", ip.String())
		}
		log.Log(r.Context(), lvl, "request error", attrs...)
	}
	var body any
	switch {
	case he.Body != nil:
		body = he.Body
	case he.Compact:
		body = compactErrorBody(he.Message)
	default:
		body = apiErrorBody(he.Message)
	}
	if he.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(int64((he.RetryAfter+time.Second-1)/time.Second), 10))
	}
	WriteJSON(w, he.Status, body)
}

// WriteJSON writes v as JSON with status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"An internal error occurred.","object":"error"}`)) // client gone: nothing to do
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b) // client gone: nothing to do
}

// JSON writes v with status 200 and returns nil, for use as `return httpx.JSON(w, v)`.
func JSON(w http.ResponseWriter, v any) error {
	WriteJSON(w, http.StatusOK, v)
	return nil
}

// NoContent writes an empty 200 response (what Bitwarden clients expect for
// most "EmptyResult" endpoints) and returns nil.
func NoContent(w http.ResponseWriter) error {
	w.WriteHeader(http.StatusOK)
	return nil
}
