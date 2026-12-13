package httpx

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func bufLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func okHandler(f func(w http.ResponseWriter, r *http.Request)) http.Handler {
	return http.HandlerFunc(f)
}

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func decodeBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("body %q: %v", w.Body.String(), err)
	}
	return m
}

// --- errors ---

func TestWriteErrorShape(t *testing.T) {
	w := httptest.NewRecorder()
	WriteError(w, httptest.NewRequest(http.MethodGet, "/x", http.NoBody), nil, BadRequest("Bad thing."))
	if w.Code != 400 {
		t.Errorf("status %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content-type %q", ct)
	}
	m := decodeBody(t, w)
	if m["message"] != "Bad thing." || m["object"] != "error" {
		t.Errorf("body = %v", m)
	}
	ve, _ := m["validationErrors"].(map[string]any)
	if l, _ := ve[""].([]any); len(l) != 1 || l[0] != "Bad thing." {
		t.Errorf("validationErrors = %v", m["validationErrors"])
	}
	em, _ := m["errorModel"].(map[string]any)
	if em["message"] != "Bad thing." || em["object"] != "error" {
		t.Errorf("errorModel = %v", m["errorModel"])
	}
}

func TestWriteErrorCompact(t *testing.T) {
	w := httptest.NewRecorder()
	e := Forbidden("no")
	e.Compact = true
	WriteError(w, httptest.NewRequest(http.MethodGet, "/", http.NoBody), nil, e)
	m := decodeBody(t, w)
	if w.Code != 403 || m["message"] != "no" || m["object"] != "error" {
		t.Errorf("code %d body %v", w.Code, m)
	}
	if _, has := m["errorModel"]; has {
		t.Error("compact shape has no errorModel")
	}
}

func TestWriteErrorGenericDoesNotLeak(t *testing.T) {
	var buf bytes.Buffer
	w := httptest.NewRecorder()
	WriteError(w, httptest.NewRequest(http.MethodGet, "/", http.NoBody), bufLogger(&buf), errors.New("db password=hunter2 failed"))
	if w.Code != 500 {
		t.Errorf("status %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "hunter2") || strings.Contains(w.Body.String(), "db ") {
		t.Errorf("leaked: %s", w.Body.String())
	}
	if m := decodeBody(t, w); m["message"] != "An internal error occurred." {
		t.Errorf("message = %v", m["message"])
	}
	if !strings.Contains(buf.String(), "hunter2") {
		t.Error("cause should be logged server-side")
	}
}

func TestWriteErrorWrappedAndInternalCause(t *testing.T) {
	cause := errors.New("sql: secret table missing")
	for name, err := range map[string]error{
		"Internal":   Internal(cause),
		"WithErr":    BadRequest("nope").WithErr(cause),
		"wrapped":    errors.Join(errors.New("ctx"), NotFound("")),
		"Errorf 500": Errorf(500, "oops %d", 1).WithErr(cause),
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			WriteError(w, httptest.NewRequest(http.MethodGet, "/", http.NoBody), nil, err)
			if strings.Contains(w.Body.String(), "secret table") {
				t.Errorf("leaked cause: %s", w.Body.String())
			}
		})
	}
	w := httptest.NewRecorder()
	WriteError(w, httptest.NewRequest(http.MethodGet, "/", http.NoBody), nil, errors.Join(errors.New("ctx"), NotFound("")))
	if w.Code != 404 {
		t.Errorf("joined *Error should be found, status %d", w.Code)
	}
}

func TestIdentityError(t *testing.T) {
	w := httptest.NewRecorder()
	WriteError(w, httptest.NewRequest(http.MethodPost, "/identity/connect/token", http.NoBody), nil,
		IdentityError(400, "invalid_grant", "Username or password is incorrect."))
	if w.Code != 400 {
		t.Fatalf("status %d", w.Code)
	}
	m := decodeBody(t, w)
	if m["error"] != "invalid_grant" || m["error_description"] != "Username or password is incorrect." {
		t.Errorf("body = %v", m)
	}
	em, _ := m["ErrorModel"].(map[string]any)
	if em["Message"] != "Username or password is incorrect." || em["Object"] != "error" {
		t.Errorf("ErrorModel = %v", m["ErrorModel"])
	}
}

func TestErrorHelpers(t *testing.T) {
	tests := []struct {
		e      *Error
		status int
	}{
		{BadRequest("x"), 400}, {Unauthorized("x"), 401}, {Forbidden("x"), 403}, {NotFound(""), 404},
		{TooManyRequests(), 429}, {Internal(nil), 500}, {NotImplemented(), 501}, {Errorf(418, "t"), 418},
	}
	for _, tt := range tests {
		if tt.e.Status != tt.status || tt.e.Message == "" || tt.e.Error() == "" {
			t.Errorf("%+v", tt.e)
		}
	}
	if NotFound("").Message != "Resource not found." {
		t.Error("default 404 message")
	}
	c := errors.New("c")
	if !errors.Is(BadRequest("x").WithErr(c), c) {
		t.Error("Unwrap")
	}
}

func TestJSONAndNoContent(t *testing.T) {
	w := httptest.NewRecorder()
	if err := JSON(w, map[string]int{"a": 1}); err != nil || w.Code != 200 || decodeBody(t, w)["a"] != float64(1) {
		t.Errorf("JSON: %v %d %s", err, w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	if err := NoContent(w); err != nil || w.Code != 200 || w.Body.Len() != 0 {
		t.Errorf("NoContent")
	}
	w = httptest.NewRecorder()
	WriteJSON(w, 200, make(chan int)) // unmarshalable
	if w.Code != 500 || !strings.Contains(w.Body.String(), "internal error") {
		t.Errorf("marshal failure: %d %s", w.Code, w.Body)
	}
}

// --- router ---

func TestRouterWithOrder(t *testing.T) {
	var order []string
	mk := func(name string) Middleware {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				order = append(order, name+">")
				next.ServeHTTP(w, r)
				order = append(order, "<"+name)
			})
		}
	}
	rt := NewRouter(nil)
	sub := rt.With(mk("a"), mk("b"))
	sub.Handle("GET /x", func(_ http.ResponseWriter, _ *http.Request) error {
		order = append(order, "h")
		return nil
	}, mk("c"))
	rt.Handle("GET /plain", func(_ http.ResponseWriter, _ *http.Request) error {
		order = append(order, "plain")
		return nil
	})
	serve(rt, httptest.NewRequest(http.MethodGet, "/x", http.NoBody))
	if got := strings.Join(order, ","); got != "a>,b>,c>,h,<c,<b,<a" {
		t.Errorf("order = %s", got)
	}
	order = nil
	serve(rt, httptest.NewRequest(http.MethodGet, "/plain", http.NoBody))
	if got := strings.Join(order, ","); got != "plain" {
		t.Errorf("With must not leak into parent: %s", got)
	}
}

func TestRouterWithChained(t *testing.T) {
	var order []string
	mk := func(name string) Middleware {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				order = append(order, name)
				next.ServeHTTP(w, r)
			})
		}
	}
	rt := NewRouter(nil)
	a := rt.With(mk("a"))
	b := a.With(mk("b"))
	c := a.With(mk("c"))
	b.HandleHTTP("GET /b", http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { order = append(order, "hb") }))
	c.HandleHTTP("GET /c", http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { order = append(order, "hc") }))
	serve(rt, httptest.NewRequest(http.MethodGet, "/b", http.NoBody))
	serve(rt, httptest.NewRequest(http.MethodGet, "/c", http.NoBody))
	if got := strings.Join(order, ","); got != "a,b,hb,a,c,hc" {
		t.Errorf("order = %s", got)
	}
}

func TestRouterPatternWithoutMethodPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("expected panic")
		}
	}()
	NewRouter(nil).Handle("/no-method", func(_ http.ResponseWriter, _ *http.Request) error { return nil })
}

func TestRouterWritesHandlerError(t *testing.T) {
	var buf bytes.Buffer
	rt := NewRouter(bufLogger(&buf))
	rt.Handle("GET /e", func(_ http.ResponseWriter, _ *http.Request) error { return NotFound("") })
	rt.Handle("GET /p/{id}", func(w http.ResponseWriter, r *http.Request) error {
		return JSON(w, map[string]string{"id": r.PathValue("id")})
	})
	if w := serve(rt, httptest.NewRequest(http.MethodGet, "/e", http.NoBody)); w.Code != 404 {
		t.Errorf("status %d", w.Code)
	}
	if w := serve(rt, httptest.NewRequest(http.MethodGet, "/p/42", http.NoBody)); w.Code != 200 || decodeBody(t, w)["id"] != "42" {
		t.Errorf("path value: %s", w.Body)
	}
	if rt.Logger() == nil {
		t.Error("logger")
	}
	if NewRouter(nil).Logger() == nil {
		t.Error("default logger")
	}
}

// --- recover ---

func TestRecover(t *testing.T) {
	var buf bytes.Buffer
	h := Recover(bufLogger(&buf))(okHandler(func(_ http.ResponseWriter, _ *http.Request) { panic("kaboom secret") }))
	w := serve(h, httptest.NewRequest(http.MethodGet, "/boom", http.NoBody))
	if w.Code != 500 {
		t.Errorf("status %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "kaboom") {
		t.Errorf("panic value leaked to client: %s", w.Body)
	}
	if decodeBody(t, w)["message"] != "An internal error occurred." {
		t.Errorf("body %s", w.Body)
	}
	if !strings.Contains(buf.String(), "kaboom") {
		t.Error("panic should be logged")
	}
}

func TestRecoverRepanicsAbortHandler(t *testing.T) {
	h := Recover(bufLogger(&bytes.Buffer{}))(okHandler(func(_ http.ResponseWriter, _ *http.Request) { panic(http.ErrAbortHandler) }))
	defer func() {
		if e, ok := recover().(error); !ok || !errors.Is(e, http.ErrAbortHandler) {
			t.Error("ErrAbortHandler must propagate")
		}
	}()
	serve(h, httptest.NewRequest(http.MethodGet, "/", http.NoBody))
}

func TestChain(t *testing.T) {
	var order []string
	mk := func(n string) Middleware {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { order = append(order, n); next.ServeHTTP(w, r) })
		}
	}
	h := Chain(okHandler(func(_ http.ResponseWriter, _ *http.Request) { order = append(order, "h") }), mk("1"), mk("2"))
	serve(h, httptest.NewRequest(http.MethodGet, "/", http.NoBody))
	if strings.Join(order, "") != "12h" {
		t.Errorf("order %v", order)
	}
}

// --- logging ---

func TestLoggingOmitsQueryString(t *testing.T) {
	var buf bytes.Buffer
	h := Logging(bufLogger(&buf))(okHandler(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "hello")
	}))
	r := httptest.NewRequest(http.MethodGet, "/api/x?token=SECRET&access_token=SECRET2", http.NoBody)
	r.Header.Set("Authorization", "Bearer SECRET3")
	serve(h, r)
	out := buf.String()
	for _, s := range []string{"SECRET", "token=", "access_token"} {
		if strings.Contains(out, s) {
			t.Errorf("log contains %q: %s", s, out)
		}
	}
	for _, want := range []string{"route=unmatched", "status=200", "bytes=5", "method=GET"} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q: %s", want, out)
		}
	}
}

func TestLoggingRouteNotPathAtInfo(t *testing.T) {
	r := NewRouter(nil)
	r.Handle("GET /icons/{domain}/icon.png", func(w http.ResponseWriter, _ *http.Request) error { return NoContent(w) })
	var info, dbg bytes.Buffer
	for _, c := range []struct {
		buf *bytes.Buffer
		lvl slog.Level
	}{{&info, slog.LevelInfo}, {&dbg, slog.LevelDebug}} {
		l := slog.New(slog.NewTextHandler(c.buf, &slog.HandlerOptions{Level: c.lvl}))
		h := Logging(l)(r)
		serve(h, httptest.NewRequest(http.MethodGet, "/icons/private-bank.example/icon.png", http.NoBody))
	}
	if strings.Contains(info.String(), "private-bank.example") || !strings.Contains(info.String(), "route=\"GET /icons/{domain}/icon.png\"") {
		t.Errorf("info log: %s", info.String())
	}
	if !strings.Contains(dbg.String(), "path=/icons/private-bank.example/icon.png") {
		t.Errorf("debug log keeps the path: %s", dbg.String())
	}
}

func TestLogErr(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{&fs.PathError{Op: "open", Path: "private-bank.example.png", Err: errors.New("permission denied")}, "permission denied"},
		{errors.New("550 5.1.1 <alice@example.com> user unknown\nforged"), "550 5.1.1 <<email>> user unknown" + "forged"},
		{nil, ""},
	} {
		if got := LogErr(c.err); got != c.want {
			t.Errorf("LogErr(%v) = %q, want %q", c.err, got, c.want)
		}
	}
	if a, b := HashForLog(" Alice@Example.com"), HashForLog("alice@example.com"); a != b || strings.Contains(a, "alice") {
		t.Errorf("HashForLog %q %q", a, b)
	}
}

func TestLoggingLevelsAndOptions(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	h := Logging(l)(okHandler(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	serve(h, httptest.NewRequest(http.MethodGet, "/alive", http.NoBody))
	serve(h, httptest.NewRequest(http.MethodGet, "/app/main.js", http.NoBody))
	serve(h, httptest.NewRequest(http.MethodOptions, "/api/x", http.NoBody))
	if buf.Len() != 0 {
		t.Errorf("static, alive and OPTIONS must not log at info: %s", buf.String())
	}
	serve(h, httptest.NewRequest(http.MethodPost, "/identity/connect/token", http.NoBody))
	if !strings.Contains(buf.String(), "status=204") {
		t.Errorf("log: %s", buf.String())
	}
}

// --- security headers ---

func TestSecurityHeadersDefaults(t *testing.T) {
	h := SecurityHeaders(HeaderOptions{})(okHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte("{}"))
	}))
	w := serve(h, httptest.NewRequest(http.MethodGet, "/api/x", http.NoBody))
	hd := w.Header()
	if hd.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("nosniff")
	}
	if hd.Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Error("X-Frame-Options")
	}
	csp := hd.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "frame-ancestors 'self'", "script-src 'self' 'wasm-unsafe-eval'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %s", want, csp)
		}
	}
	if hd.Get("Cache-Control") != "no-cache, no-store, max-age=0" {
		t.Errorf("Cache-Control = %q", hd.Get("Cache-Control"))
	}
	if hd.Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Error("CORP")
	}
	if hd.Get("Referrer-Policy") == "" || hd.Get("Permissions-Policy") == "" || hd.Get("X-XSS-Protection") != "0" {
		t.Error("misc headers")
	}
	if hd.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS must be off without HTTPS option")
	}
}

func TestSecurityHeadersHSTS(t *testing.T) {
	h := SecurityHeaders(HeaderOptions{HTTPS: true})(okHandler(func(_ http.ResponseWriter, _ *http.Request) {}))
	hsts := serve(h, httptest.NewRequest(http.MethodGet, "/", http.NoBody)).Header().Get("Strict-Transport-Security")
	if !strings.HasPrefix(hsts, "max-age=") || strings.Contains(hsts, "includeSubDomains") {
		t.Errorf("HSTS = %q", hsts)
	}
}

func TestSecurityHeadersCacheControlKept(t *testing.T) {
	for _, tt := range []struct {
		name string
		set  func(w http.ResponseWriter)
	}{
		{"explicit write header", func(w http.ResponseWriter) { w.WriteHeader(http.StatusOK) }},
		{"implicit via write", func(w http.ResponseWriter) { w.Write([]byte("x")) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := SecurityHeaders(HeaderOptions{})(okHandler(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Cache-Control", "public, max-age=60")
				tt.set(w)
			}))
			if got := serve(h, httptest.NewRequest(http.MethodGet, "/", http.NoBody)).Header().Get("Cache-Control"); got != "public, max-age=60" {
				t.Errorf("Cache-Control = %q", got)
			}
		})
	}
}

func TestSecurityHeadersNoWriteStillGetsDefaultsFromRecorder(t *testing.T) {
	// A handler that writes nothing: headers set up-front are still present.
	h := SecurityHeaders(HeaderOptions{})(okHandler(func(_ http.ResponseWriter, _ *http.Request) {}))
	w := serve(h, httptest.NewRequest(http.MethodGet, "/", http.NoBody))
	if w.Header().Get("Content-Security-Policy") == "" {
		t.Error("CSP should be set even if the handler writes nothing")
	}
}

func TestSecurityHeadersImage(t *testing.T) {
	h := SecurityHeaders(HeaderOptions{})(okHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Write([]byte("<svg/>"))
	}))
	hd := serve(h, httptest.NewRequest(http.MethodGet, "/icons/x/icon.png", http.NoBody)).Header()
	if hd.Get("Content-Security-Policy") != imageCSP || !strings.Contains(imageCSP, "script-src 'none'") {
		t.Errorf("CSP = %q", hd.Get("Content-Security-Policy"))
	}
	if _, has := hd["Cross-Origin-Resource-Policy"]; has {
		t.Error("image responses must not carry CORP")
	}
	if hd.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("nosniff must stay")
	}
}

func TestSecurityHeadersHandlerCanDeleteCSP(t *testing.T) {
	h := SecurityHeaders(HeaderOptions{})(okHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Del("Content-Security-Policy")
		w.Header().Del("X-Frame-Options")
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html/>"))
	}))
	hd := serve(h, httptest.NewRequest(http.MethodGet, "/duo-connector.html", http.NoBody)).Header()
	if hd.Get("Content-Security-Policy") != "" || hd.Get("X-Frame-Options") != "" {
		t.Errorf("deleted headers reappeared: %v", hd)
	}
}

func TestSecurityHeadersImageDoesNotResurrectDeletedCSP(t *testing.T) {
	h := SecurityHeaders(HeaderOptions{})(okHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Del("Content-Security-Policy")
		w.Header().Set("Content-Type", "image/png")
		w.WriteHeader(http.StatusOK)
	}))
	if got := serve(h, httptest.NewRequest(http.MethodGet, "/", http.NoBody)).Header().Get("Content-Security-Policy"); got != "" {
		t.Errorf("CSP = %q", got)
	}
}

func TestSecurityHeadersWebsocketUpgrade(t *testing.T) {
	h := SecurityHeaders(HeaderOptions{})(okHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	hd := serve(h, httptest.NewRequest(http.MethodGet, "/notifications/hub", http.NoBody)).Header()
	if hd.Get("X-Frame-Options") != "" || hd.Get("Permissions-Policy") != "" {
		t.Errorf("upgrade headers: %v", hd)
	}
}

func TestCSPAllowedSources(t *testing.T) {
	csp := HeaderOptions{AllowedIframeAncestors: "https://a.example", AllowedConnectSrc: "https://c.example", IconServiceCSP: "https://i.example"}.CSP()
	for _, want := range []string{"https://a.example", "https://c.example", "https://i.example"} {
		if !strings.Contains(csp, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(HeaderOptions{}.CSP(), "  ") || strings.Contains(HeaderOptions{}.CSP(), " ;") {
		t.Errorf("unclean CSP: %s", HeaderOptions{}.CSP())
	}
}

// --- CORS ---

func TestCORS(t *testing.T) {
	const own = "https://vault.example.com"
	var nextCalled bool
	h := CORS(CORSOptions{DomainOrigin: own})(okHandler(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))
	tests := []struct {
		name        string
		method      string
		origin      string
		reqMethod   string
		reqHeaders  string
		wantACAO    string
		wantMethods bool
		wantHeaders string
		wantNext    bool
		wantCode    int
	}{
		{"own origin", "GET", own, "", "", own, false, "", true, 204},
		{"file origin", "GET", "file://", "", "", "file://", false, "", true, 204},
		{"desktop origin", "GET", "bw-desktop-file://bundle", "", "", "bw-desktop-file://bundle", false, "", true, 204},
		{"no origin", "GET", "", "", "", "", false, "", true, 204},
		{"disallowed origin", "GET", "https://evil.example", "", "", "", false, "", true, 204},
		{"prefix of allowed", "GET", own + ".evil.example", "", "", "", false, "", true, 204},
		{"null origin", "GET", "null", "", "", "", false, "", true, 204},
		{"preflight allowed", "OPTIONS", own, "POST", "", own, true, "", false, 200},
		{"preflight allowed reflects headers", "OPTIONS", own, "POST", "Authorization, Content-Type, Device-Type", own, true,
			"Authorization, Content-Type, Device-Type", false, 200},
		{"preflight illegal header chars", "OPTIONS", own, "POST", "x\r\nSet-Cookie: a=b", own, true, "", false, 200},
		{"preflight header injection chars", "OPTIONS", own, "POST", "a;b", own, true, "", false, 200},
		{"preflight header with colon", "OPTIONS", own, "POST", "a:b", own, true, "", false, 200},
		{"preflight huge header list", "OPTIONS", own, "POST", strings.Repeat("a,", 600), own, true, "", false, 200},
		{"preflight disallowed origin", "OPTIONS", "https://evil.example", "POST", "Authorization", "", false, "", false, 200},
		{"options without request method passes through", "OPTIONS", own, "", "", own, false, "", true, 204},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nextCalled = false
			r := httptest.NewRequest(tt.method, "/api/x", http.NoBody)
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			if tt.reqMethod != "" {
				r.Header.Set("Access-Control-Request-Method", tt.reqMethod)
			}
			if tt.reqHeaders != "" {
				r.Header.Set("Access-Control-Request-Headers", tt.reqHeaders)
			}
			w := serve(h, r)
			hd := w.Header()
			if got := hd.Get("Access-Control-Allow-Origin"); got != tt.wantACAO {
				t.Errorf("ACAO = %q want %q", got, tt.wantACAO)
			}
			if !strings.Contains(strings.Join(hd.Values("Vary"), ","), "Origin") {
				t.Error("Vary: Origin missing")
			}
			if (hd.Get("Access-Control-Allow-Methods") != "") != tt.wantMethods {
				t.Errorf("Allow-Methods = %q", hd.Get("Access-Control-Allow-Methods"))
			}
			if got := hd.Get("Access-Control-Allow-Headers"); got != tt.wantHeaders {
				t.Errorf("Allow-Headers = %q want %q", got, tt.wantHeaders)
			}
			// Credentials are allowed exactly where the origin is, on preflights
			// and on actual responses, never with a wildcard origin.
			if wantCred := tt.wantACAO != ""; (hd.Get("Access-Control-Allow-Credentials") == "true") != wantCred {
				t.Errorf("Allow-Credentials = %q, origin allowed: %v", hd.Get("Access-Control-Allow-Credentials"), wantCred)
			}
			if hd.Get("Access-Control-Allow-Origin") == "*" {
				t.Error("wildcard origin")
			}
			if nextCalled != tt.wantNext || w.Code != tt.wantCode {
				t.Errorf("next=%v code=%d", nextCalled, w.Code)
			}
		})
	}
}

func TestSecurityHeadersOpenerPolicyAndBaseURI(t *testing.T) {
	htmlH := SecurityHeaders(HeaderOptions{})(okHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte("<p>"))
	}))
	if got := serve(htmlH, httptest.NewRequest(http.MethodGet, "/", http.NoBody)).Header().Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
		t.Errorf("HTML COOP = %q", got)
	}
	// A handler's own policy is kept.
	own := SecurityHeaders(HeaderOptions{})(okHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
		w.Write([]byte("<p>"))
	}))
	if got := serve(own, httptest.NewRequest(http.MethodGet, "/", http.NoBody)).Header().Get("Cross-Origin-Opener-Policy"); got != "same-origin-allow-popups" {
		t.Errorf("handler COOP overwritten: %q", got)
	}
	for _, ct := range []string{"application/json", "image/png", "application/javascript", "text/css", ""} {
		h := SecurityHeaders(HeaderOptions{})(okHandler(func(w http.ResponseWriter, _ *http.Request) {
			if ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		if got := serve(h, httptest.NewRequest(http.MethodGet, "/x", http.NoBody)).Header().Get("Cross-Origin-Opener-Policy"); got != "" {
			t.Errorf("COOP on %q = %q, want none", ct, got)
		}
	}
	csp := HeaderOptions{}.CSP()
	if !strings.Contains(csp, "base-uri 'none'") {
		t.Errorf("CSP: %s", csp)
	}
}
