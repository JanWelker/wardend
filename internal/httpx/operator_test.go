package httpx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

// A client hang-up is not a server error: no ERROR line, no 500 in the
// access line. A server-side timeout (a derived deadline while the request
// is still live) stays an error.
func TestWriteErrorClientGone(t *testing.T) {
	for _, tc := range []struct {
		name       string
		cancelReq  bool
		err        error
		wantStatus int
		wantError  bool
	}{
		{"client canceled", true, fmt.Errorf("list ciphers: %w", context.Canceled), StatusClientClosedRequest, false},
		{"client gone, deadline", true, context.DeadlineExceeded, StatusClientClosedRequest, false},
		{"broken pipe", false, fmt.Errorf("copy: %w", syscall.EPIPE), StatusClientClosedRequest, false},
		{"connection reset", false, syscall.ECONNRESET, StatusClientClosedRequest, false},
		{"server timeout", false, fmt.Errorf("query: %w", context.DeadlineExceeded), http.StatusInternalServerError, true},
		{"canceled but request live", false, context.Canceled, http.StatusInternalServerError, true},
		{"plain error", true, errors.New("disk full"), http.StatusInternalServerError, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancelReq {
				cancel()
			}
			r := httptest.NewRequest(http.MethodGet, "/api/sync", http.NoBody).WithContext(ctx)
			w := httptest.NewRecorder()
			WriteError(w, r, log, tc.err)
			if w.Code != tc.wantStatus {
				t.Errorf("status %d, want %d", w.Code, tc.wantStatus)
			}
			if got := strings.Contains(buf.String(), "level=ERROR"); got != tc.wantError {
				t.Errorf("error-level line %v, want %v:\n%s", got, tc.wantError, buf.String())
			}
		})
	}
}

var reqIDLine = regexp.MustCompile(`req_id=([0-9A-Za-z._-]+)`)

// Every request gets an ID in the response header and in both log lines.
// A client-supplied ID is taken only from a trusted proxy and only when it
// is plain.
func TestRequestID(t *testing.T) {
	proxy := netip.MustParsePrefix("10.0.0.0/8")
	res := NewIPResolver([]netip.Prefix{proxy}, "")
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, r, log, Internal(errors.New("boom")))
	}), res.RequestID(), res.Middleware(), Logging(log))

	for _, tc := range []struct {
		name, peer, sent string
		keep             bool
	}{
		{"no header", "203.0.113.5:1000", "", false},
		{"untrusted peer", "203.0.113.5:1000", "client-chosen-id", false},
		{"trusted proxy", "10.1.2.3:1000", "proxy-id-123", true},
		{"trusted proxy, unsafe value", "10.1.2.3:1000", "bad id\nlevel=ERROR", false},
		{"trusted proxy, too long", "10.1.2.3:1000", strings.Repeat("a", 65), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf.Reset()
			r := httptest.NewRequest(http.MethodGet, "/api/sync", http.NoBody)
			r.RemoteAddr = tc.peer
			if tc.sent != "" {
				r.Header.Set(RequestIDHeader, tc.sent)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			id := w.Header().Get(RequestIDHeader)
			if id == "" || !validRequestID(id) {
				t.Fatalf("response id %q", id)
			}
			if (id == tc.sent) != tc.keep {
				t.Fatalf("id %q, sent %q, keep %v", id, tc.sent, tc.keep)
			}
			m := reqIDLine.FindAllStringSubmatch(buf.String(), -1)
			if len(m) != 2 || m[0][1] != id || m[1][1] != id {
				t.Fatalf("log lines do not both carry %q:\n%s", id, buf.String())
			}
		})
	}
	a, b := newRequestID(), newRequestID()
	if a == b || len(a) != 16 {
		t.Fatalf("ids %q %q", a, b)
	}
}
