// Package httpx is the HTTP toolkit shared by all modules: a router over
// http.ServeMux, size-limited JSON and form decoding, Bitwarden-shaped
// errors and the middleware chain (recovery, security headers, CORS, client
// IP, rate limiting, logging).
package httpx

import (
	"log/slog"
	"net/http"
	"strings"
)

// HandlerFunc is an HTTP handler that returns an error. A nil error means the
// handler wrote the response; a non-nil error is written by WriteError.
type HandlerFunc func(w http.ResponseWriter, r *http.Request) error

// Middleware wraps a handler.
type Middleware func(http.Handler) http.Handler

// Router registers routes on an http.ServeMux with method patterns
// ("GET /api/accounts/profile", "POST /api/ciphers/{id}/share").
type Router struct {
	mux    *http.ServeMux
	log    *slog.Logger
	mw     []Middleware
	routes *[]string
}

// NewRouter returns an empty router.
func NewRouter(log *slog.Logger) *Router {
	if log == nil {
		log = slog.Default()
	}
	return &Router{mux: http.NewServeMux(), log: log, routes: new([]string)}
}

// Routes returns every registered pattern in registration order. Tests use
// it to check that no route is reachable without authentication by mistake.
func (r *Router) Routes() []string { return append([]string(nil), (*r.routes)...) }

// Logger returns the router's logger.
func (r *Router) Logger() *slog.Logger { return r.log }

// With returns a view of the router that applies mw (outermost first) to
// every route registered through it. The underlying mux is shared.
//
//	authed := r.With(d.Auth.Require())
//	authed.Handle("GET /api/sync", h.sync)
func (r *Router) With(mw ...Middleware) *Router {
	c := *r
	c.mw = append(append([]Middleware(nil), r.mw...), mw...)
	return &c
}

// Handle registers h for pattern with optional per-route middleware.
// Patterns must include the method. Registering a conflicting pattern panics
// at startup (http.ServeMux behaviour), which tests catch.
func (r *Router) Handle(pattern string, h HandlerFunc, mw ...Middleware) {
	if !strings.Contains(pattern, " ") {
		panic("httpx: pattern without method: " + pattern)
	}
	handler := r.adapt(h)
	all := append(append([]Middleware(nil), r.mw...), mw...)
	for i := len(all) - 1; i >= 0; i-- {
		handler = all[i](handler)
	}
	r.mux.Handle(pattern, handler)
	*r.routes = append(*r.routes, pattern)
}

// HandleHTTP registers a plain http.Handler (e.g. a file server or websocket
// upgrade) with the router's middleware.
func (r *Router) HandleHTTP(pattern string, h http.Handler, mw ...Middleware) {
	all := append(append([]Middleware(nil), r.mw...), mw...)
	for i := len(all) - 1; i >= 0; i-- {
		h = all[i](h)
	}
	r.mux.Handle(pattern, h)
	*r.routes = append(*r.routes, pattern)
}

func (r *Router) adapt(h HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if err := h(w, req); err != nil {
			WriteError(w, req, r.log, err)
		}
	})
}

// ServeHTTP dispatches to the registered routes.
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if ri, ok := req.Context().Value(routeKey{}).(*routeInfo); ok {
		defer func() { ri.pattern = req.Pattern }() // Go sets Pattern on the request it dispatches
	}
	r.mux.ServeHTTP(w, req)
}
