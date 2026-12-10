// Package icons implements website icons (GET /icons/{domain}/icon.png).
//
// This is the server's main SSRF surface: the domain comes from an
// unauthenticated URL and the server then talks to it. Defence in depth:
//
//   - the domain is validated strictly (ValidateDomain) before anything else;
//   - every outbound connection goes through newSafeClient, whose dialer
//     rejects non-global addresses AFTER DNS resolution and only allows ports
//     80/443, so DNS rebinding and redirects to internal hosts fail at connect;
//   - redirects are limited to 5 hops, each re-validated;
//   - bodies are size-limited, bytes are checked by magic number, SVG is refused
//     and the response carries nosniff plus a restrictive CSP;
//   - fetches are rate limited per client IP, de-duplicated per domain and
//     capped globally.
//
// Mode (WARDEND_ICON_SERVICE, read by internal/config): "internal" fetches
// icons, "none" (always 404, clients show their built-in globe) never makes an
// outbound request. WARDEND_ICON_REDIRECT_URL (a preset or an https template
// containing "{}") answers with a redirect to an external service instead of
// fetching; "none" always wins.
package icons

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/storage"
)

var presets = map[string]string{
	"bitwarden":  "https://icons.bitwarden.net/{}/icon.png",
	"duckduckgo": "https://icons.duckduckgo.com/ip3/{}.ico",
	"google":     "https://www.google.com/s2/favicons?domain={}&sz=32",
}

type settings struct {
	mode         string // internal, none, redirect
	redirectTmpl string
	redirectCode int
	deny         *regexp.Regexp
	ttl, negTTL  time.Duration
	fetchTimeout time.Duration
	maxConc      int
}

func readSettings(cfg *config.Config) (settings, error) {
	r := config.NewReader(cfg.Lookup)
	s := settings{
		mode:         cfg.IconService,
		ttl:          cfg.IconCacheTTL,
		negTTL:       cfg.IconCacheNegTTL,
		fetchTimeout: cfg.IconFetchTimeout,
	}
	tmpl := r.String("WARDEND_ICON_REDIRECT_URL", "")
	s.redirectCode = r.Int("WARDEND_ICON_REDIRECT_CODE", 302, 301, 308)
	s.maxConc = r.Int("WARDEND_ICON_MAX_CONCURRENT", 8, 1, 256)
	if rx := r.String("WARDEND_ICON_DENY_REGEX", ""); rx != "" {
		re, err := regexp.Compile(rx)
		if err != nil {
			r.Fail("WARDEND_ICON_DENY_REGEX", "invalid regular expression")
		}
		s.deny = re
	}
	if err := r.Err(); err != nil {
		return s, err
	}
	switch s.redirectCode {
	case 301, 302, 307, 308:
	default:
		return s, errors.New("WARDEND_ICON_REDIRECT_CODE: must be 301, 302, 307 or 308")
	}
	if tmpl != "" && s.mode != "none" {
		if p, ok := presets[strings.ToLower(tmpl)]; ok {
			tmpl = p
		}
		u, err := url.Parse(strings.ReplaceAll(tmpl, "{}", "example.com"))
		if err != nil || u.Scheme != "https" || u.Host == "" || strings.Count(tmpl, "{}") != 1 {
			return s, errors.New("WARDEND_ICON_REDIRECT_URL: must be a preset (bitwarden, duckduckgo, google) or an https URL containing {} once")
		}
		s.mode, s.redirectTmpl = "redirect", tmpl
	}
	return s, nil
}

// CSPSources returns the img-src sources the web vault needs in redirect
// mode (the external service's origin; Google redirects once more to
// gstatic.com), or "" when icons are served locally.
func CSPSources(cfg *config.Config) (string, error) {
	st, err := readSettings(cfg)
	if err != nil || st.mode != "redirect" {
		return "", err
	}
	u, err := url.Parse(strings.ReplaceAll(st.redirectTmpl, "{}", "example.com"))
	if err != nil {
		return "", fmt.Errorf("icon redirect url: %w", err)
	}
	src := "https://" + u.Host
	if u.Host == "www.google.com" {
		src += " https://*.gstatic.com"
	}
	return src, nil
}

// Register adds the icons route and the cache purge job.
func Register(r *httpx.Router, d *app.Deps) error {
	st, err := readSettings(d.Config)
	if err != nil {
		return err
	}
	h := &handler{
		d:       d,
		s:       st,
		f:       &fetcher{client: newSafeClient(st.fetchTimeout)},
		sem:     make(chan struct{}, st.maxConc),
		flights: map[string]*flight{},
		limiter: httpx.NewLimiter(60, 30, d.Config.RateLimitMaxKeys, d.Clock.Now),
	}
	r.HandleHTTP("GET /icons/{domain}/icon.png", http.HandlerFunc(h.serve))
	if st.mode == "internal" {
		d.Jobs.Every("icons-purge", 6*time.Hour, h.purge)
	}
	return nil
}

type handler struct {
	d       *app.Deps
	s       settings
	f       *fetcher
	sem     chan struct{}
	limiter *httpx.Limiter

	mu      sync.Mutex
	flights map[string]*flight
}

type flight struct {
	done chan struct{}
}

func (h *handler) notFound(w http.ResponseWriter, ttl time.Duration) {
	w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", int64(ttl.Seconds())))
	w.WriteHeader(http.StatusNotFound)
}

func (h *handler) serve(w http.ResponseWriter, r *http.Request) {
	domain, err := ValidateDomain(r.PathValue("domain"))
	if err != nil || (h.s.deny != nil && h.s.deny.MatchString(domain)) {
		h.notFound(w, h.s.negTTL)
		return
	}
	switch h.s.mode {
	case "none":
		h.notFound(w, 24*time.Hour)
	case "redirect":
		// The external service does the fetching; the domain is already
		// syntactically validated and contains only [a-z0-9.-].
		w.Header().Set("Location", strings.Replace(h.s.redirectTmpl, "{}", domain, 1))
		w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", int64(h.s.ttl.Seconds())))
		w.WriteHeader(h.s.redirectCode)
	default:
		h.serveInternal(w, r, domain)
	}
}

func (h *handler) serveInternal(w http.ResponseWriter, r *http.Request, domain string) {
	name := domain + ".png"
	if h.negCached(name) {
		h.notFound(w, h.s.negTTL)
		return
	}
	if data, ok := h.cached(name); ok {
		h.write(w, data)
		return
	}
	// Cache miss: this costs outbound traffic, so it is rate limited per IP.
	if !h.limiter.AllowIP(r) {
		httpx.WriteError(w, r, nil, httpx.TooManyRequests())
		return
	}
	if !h.fetchOnce(r.Context(), domain, name) {
		if r.Context().Err() == nil {
			if h.negCached(name) {
				h.notFound(w, h.s.negTTL)
			} else {
				// Overloaded: not cached, so a later request may succeed.
				w.Header().Set("Retry-After", "30")
				http.Error(w, "", http.StatusServiceUnavailable)
			}
		}
		return
	}
	if data, ok := h.cached(name); ok {
		h.write(w, data)
		return
	}
	h.notFound(w, h.s.negTTL)
}

// fetchOnce downloads domain's icon exactly once among concurrent callers
// and stores the result (icon or miss marker). It reports false only when the
// caller gave up or the global concurrency cap was hit.
func (h *handler) fetchOnce(ctx context.Context, domain, name string) bool {
	h.mu.Lock()
	fl, running := h.flights[domain]
	if !running {
		select {
		case h.sem <- struct{}{}:
		default:
			h.mu.Unlock()
			return false
		}
		fl = &flight{done: make(chan struct{})}
		h.flights[domain] = fl
		go func() {
			// Detached from the request so one client hanging up does not
			// fail everyone waiting on this domain; still bounded in time.
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), h.s.fetchTimeout)
			defer cancel()
			h.fetchAndStore(fctx, domain, name)
			h.mu.Lock()
			delete(h.flights, domain)
			h.mu.Unlock()
			<-h.sem
			close(fl.done)
		}()
	}
	h.mu.Unlock()
	select {
	case <-fl.done:
		return true
	case <-ctx.Done():
		return false
	}
}

func (h *handler) fetchAndStore(ctx context.Context, domain, name string) {
	data, _, err := h.f.download(ctx, domain)
	if err != nil {
		h.d.Log.Debug("icon not found", "domain", domain, "blocked", isBlocked(err))
		// Misses are cached, including blocked hosts, so repeated requests
		// for them cost nothing.
		_, _ = h.d.Files.Put(ctx, storage.IconCache, name+".miss", strings.NewReader(""), 0)
		return
	}
	if _, err := h.d.Files.Put(ctx, storage.IconCache, name, strings.NewReader(string(data)), maxIconBytes); err != nil {
		h.d.Log.Warn("saving icon failed", "err", err)
	}
}

func expired(mod, now time.Time, ttl time.Duration) bool {
	return ttl > 0 && now.Sub(mod) >= ttl
}

// negCached reports whether a non-expired miss marker exists; an expired one
// is removed.
func (h *handler) negCached(name string) bool {
	f, _, err := h.d.Files.Open(storage.IconCache, name+".miss")
	if err != nil {
		return false
	}
	st, err := f.Stat()
	f.Close()
	if err != nil {
		return false
	}
	if expired(st.ModTime(), time.Now(), h.s.negTTL) {
		_ = h.d.Files.Delete(storage.IconCache, name+".miss")
		return false
	}
	return true
}

func (h *handler) cached(name string) ([]byte, bool) {
	f, size, err := h.d.Files.Open(storage.IconCache, name)
	if err != nil || size > maxIconBytes {
		return nil, false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || expired(st.ModTime(), time.Now(), h.s.ttl) {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(f, maxIconBytes+1))
	if err != nil || detectImage(b) == "" { // re-check what is on disk
		return nil, false
	}
	return b, true
}

func (h *handler) write(w http.ResponseWriter, data []byte) {
	ttl := h.s.ttl
	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}
	hd := w.Header()
	hd.Set("Content-Type", detectImage(data))
	hd.Set("Content-Length", strconv.Itoa(len(data)))
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Content-Security-Policy", "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'none'; frame-src 'none'; object-src 'none'; sandbox")
	hd.Set("Cache-Control", fmt.Sprintf("public, max-age=%d", int64(ttl.Seconds())))
	_, _ = w.Write(data) //nolint:gosec // G705: bytes are a sniffed image served with nosniff, a locked-down CSP and sandbox
}

// purge deletes expired icons and miss markers from the cache.
func (h *handler) purge(ctx context.Context) error {
	l, ok := h.d.Files.(interface {
		List(storage.Area) ([]storage.FileInfo, error)
	})
	if !ok {
		return nil
	}
	files, err := l.List(storage.IconCache)
	if err != nil {
		return fmt.Errorf("list icon cache: %w", err)
	}
	now := time.Now()
	for _, f := range files {
		ttl := h.s.ttl
		if strings.HasSuffix(f.Name, ".miss") {
			ttl = h.s.negTTL
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if expired(f.ModTime, now, ttl) {
			_ = h.d.Files.Delete(storage.IconCache, f.Name)
		}
	}
	return nil
}
