package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// DefaultMaxBody is used when a limit of 0 is passed.
const DefaultMaxBody = 4 << 20

// Body limits for unauthenticated endpoints. Anyone can send these requests,
// so they get far less than Config.MaxJSONBody: the largest legitimate
// bodies (a login form, a prelogin, an auth request) are a few KiB, a
// registration with its keys under 16 KiB.
const (
	MaxUnauthBody   = 64 << 10  // token, prelogin, hint, auth requests, verification, recover
	MaxRegisterBody = 256 << 10 // registration (carries encrypted keys)
)

type bodyTimeoutKey struct{}

// BodyReadTimeout is middleware that bounds how long DecodeJSON and
// DecodeForm may spend reading a request body: a deadline of d is set on the
// connection right before the body is read and lifted once it is read. The
// server's ReadTimeout stays long because streamed uploads (which never go
// through Decode*) need it; this keeps a client that trickles a small JSON or
// form body from holding a connection and a buffer for that long. A route
// that decodes a legitimately large body over slow links opts out with
// LongBodyRead.
func BodyReadTimeout(d time.Duration) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if d > 0 {
				r = r.WithContext(context.WithValue(r.Context(), bodyTimeoutKey{}, d))
			}
			next.ServeHTTP(w, r)
		})
	}
}

// LongBodyRead is route middleware that opts a route out of
// BodyReadTimeout, so its body may take as long as the server's
// ReadTimeout (WARDEND_HTTP_READ_TIMEOUT). Use it for routes that decode
// large bodies with DecodeJSON (imports, key rotation):
//
//	a.Handle("POST /api/ciphers/import", h.importCiphers, httpx.LongBodyRead)
func LongBodyRead(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), bodyTimeoutKey{}, time.Duration(0))))
	})
}

// readBody reads at most limit bytes of the body under the BodyReadTimeout
// deadline, if one is configured for the request. The deadline is lifted
// only after a complete read: on failure it stays, because net/http tries to
// drain the unread rest of the body before answering, and that drain must
// not wait for a client that stopped sending.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	d, _ := r.Context().Value(bodyTimeoutKey{}).(time.Duration)
	if d <= 0 {
		return io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	}
	rc := http.NewResponseController(w)
	// Not every ResponseWriter supports deadlines (recorders in tests); the
	// server's ReadTimeout still applies then.
	if rc.SetReadDeadline(time.Now().Add(d)) != nil {
		return io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		w.Header().Set("Connection", "close")
		return b, err
	}
	_ = rc.SetReadDeadline(time.Time{})
	return b, nil
}

// maxJSONDepth bounds nesting so a small body cannot cause deep recursion.
const maxJSONDepth = 64

// DecodeJSON decodes the request body into v. The body is limited to limit
// bytes (DefaultMaxBody when 0) while it is read, so an unknown or lying
// Content-Length cannot make the server buffer more. Unknown fields are
// ignored (clients send many), trailing data is rejected. Errors are 400s
// with a generic message; 413 when the body is too large. A request that
// carries a body must declare it as application/json (parameters such as
// charset are fine), otherwise the answer is 415: every official client does,
// and a body of another type (a form, text/plain from a cross-site form post)
// is not something a JSON route should interpret. An empty body is judged by
// the handler as before, whatever its Content-Type.
func DecodeJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	if limit <= 0 {
		limit = DefaultMaxBody
	}
	if r.ContentLength > limit {
		return &Error{Status: http.StatusRequestEntityTooLarge, Message: "Request body too large."}
	}
	body, err := readBody(w, r, limit)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return &Error{Status: http.StatusRequestEntityTooLarge, Message: "Request body too large."}
		}
		return BadRequest("Could not read request body.").WithErr(err)
	}
	if len(bytes.TrimSpace(body)) > 0 && !isJSONContentType(r.Header.Get("Content-Type")) {
		return &Error{Status: http.StatusUnsupportedMediaType, Message: "Expected a JSON body (Content-Type: application/json)."}
	}
	return DecodeJSONBytes(body, v)
}

// isJSONContentType reports whether a Content-Type header names
// application/json, with or without parameters.
func isJSONContentType(h string) bool {
	mt, _, err := mime.ParseMediaType(h)
	return err == nil && mt == "application/json"
}

// DecodeJSONBytes decodes a JSON document with the same rules as DecodeJSON.
func DecodeJSONBytes(body []byte, v any) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return BadRequest("Request body is empty.")
	}
	if depth(body) > maxJSONDepth {
		return BadRequest("Request body is nested too deeply.")
	}
	if err := storableJSON(body); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(v); err != nil {
		return BadRequest("Invalid JSON in request body.").WithErr(err)
	}
	if dec.More() {
		return BadRequest("Invalid JSON in request body.")
	}
	if _, err := dec.Token(); err != io.EOF {
		return BadRequest("Invalid JSON in request body.")
	}
	return nil
}

// errUnstorable is the answer to text no database column can hold.
func errUnstorable() *Error {
	return BadRequest("Text must be valid UTF-8 without NUL characters.")
}

// storableJSON refuses a body that is not UTF-8 or that has a NUL character
// (\u0000) in any string, including keys and fields the server ignores or
// keeps as raw JSON. PostgreSQL text cannot hold either, and its JSON
// parser refuses \u0000 where SQLite's accepts it: refusing both here, on
// both databases, means nothing a client sent can fail to store, or be
// parsed differently later. Official clients never send them.
func storableJSON(b []byte) error {
	if !utf8.Valid(b) {
		return errUnstorable()
	}
	inStr := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if !inStr {
			inStr = c == '"'
			continue
		}
		switch c {
		case '"':
			inStr = false
		case '\\':
			if i+5 < len(b) && b[i+1] == 'u' && string(b[i+2:i+6]) == "0000" {
				return errUnstorable()
			}
			i++ // skip the escaped character
		}
	}
	return nil
}

// StorableText reports whether s can be stored in a text column of either
// database: valid UTF-8 without NUL.
func StorableText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// depth returns the maximum nesting of objects/arrays, ignoring brackets in strings.
func depth(b []byte) int {
	d, deepest := 0, 0
	inStr, esc := false, false
	for _, c := range b {
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			d++
			if d > deepest {
				deepest = d
			}
		case '}', ']':
			d--
		}
	}
	return deepest
}

// Form holds urlencoded form values with normalized keys: lowercase and
// without underscores, so "grant_type", "GrantType" and "granttype" are the
// same key, as the identity endpoint must accept all of them.
type Form map[string]string

// Get returns the value of key (normalized) or "".
func (f Form) Get(key string) string { return f[normalizeFormKey(key)] }

// Has reports whether key was present (even empty).
func (f Form) Has(key string) bool { _, ok := f[normalizeFormKey(key)]; return ok }

// Lookup returns the value and presence of key. Empty values count as absent.
func (f Form) Lookup(key string) (string, bool) {
	v, ok := f[normalizeFormKey(key)]
	return v, ok && v != ""
}

func normalizeFormKey(k string) string {
	return strings.ReplaceAll(strings.ToLower(k), "_", "")
}

// DecodeForm reads an application/x-www-form-urlencoded body limited to
// limit bytes. The first value of each key wins.
func DecodeForm(w http.ResponseWriter, r *http.Request, limit int64) (Form, error) {
	if limit <= 0 {
		limit = DefaultMaxBody
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "application/x-www-form-urlencoded" {
		return nil, BadRequest("Expected a form body.")
	}
	if r.ContentLength > limit {
		return nil, &Error{Status: http.StatusRequestEntityTooLarge, Message: "Request body too large."}
	}
	body, err := readBody(w, r, limit)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, &Error{Status: http.StatusRequestEntityTooLarge, Message: "Request body too large.", Err: err}
		}
		return nil, BadRequest("Could not read request body.").WithErr(err)
	}
	// Parse pairs in body order so that "first occurrence wins" is
	// deterministic even when differently spelled keys normalize to the same
	// name (grant_type vs GrantType); url.ParseQuery returns a map.
	f := Form{}
	for _, pair := range strings.Split(string(body), "&") {
		if pair == "" {
			continue
		}
		rk, rv, _ := strings.Cut(pair, "=")
		k, err := url.QueryUnescape(rk)
		if err != nil {
			return nil, BadRequest("Invalid form body.").WithErr(err)
		}
		v, err := url.QueryUnescape(rv)
		if err != nil {
			return nil, BadRequest("Invalid form body.").WithErr(err)
		}
		if !StorableText(k) || !StorableText(v) {
			return nil, errUnstorable()
		}
		nk := normalizeFormKey(k)
		if _, dup := f[nk]; !dup {
			f[nk] = v
		}
	}
	return f, nil
}

// NumberOrString accepts a JSON number or string and keeps its text, for
// fields that clients send either way (e.g. emailed tokens).
type NumberOrString string

// UnmarshalJSON implements json.Unmarshaler.
func (n *NumberOrString) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*n = NumberOrString(s)
		return nil
	}
	var num json.Number
	if err := json.Unmarshal(b, &num); err != nil {
		return err
	}
	*n = NumberOrString(num.String())
	return nil
}

// IntOrString accepts a JSON number or a numeric string as an int.
type IntOrString int

// UnmarshalJSON implements json.Unmarshaler.
func (n *IntOrString) UnmarshalJSON(b []byte) error {
	var s NumberOrString
	if err := s.UnmarshalJSON(b); err != nil {
		return err
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(s)))
	if err != nil {
		return err
	}
	*n = IntOrString(v)
	return nil
}
