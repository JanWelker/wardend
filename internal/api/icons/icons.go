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
//   - bodies are size-limited, bytes are decoded or parsed as an image and rebuilt (sanitizeIcon: no metadata,
//     no trailing data), SVG is refused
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
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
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
	maxPerIP     int   // concurrent fetches one client may start
	cacheBytes   int64 // on-disk cache budget
	cacheEntries int
	// cachePerDomain bounds the stored icons per registrable domain, so
	// made-up sub-domains of one zone cannot fill the cache.
	cachePerDomain int
}

const (
	// maxFetchTimeout caps the configured fetch timeout so a slow host cannot
	// pin one of the global fetch slots for long.
	maxFetchTimeout = 8 * time.Second
	// negMaxEntries bounds the in-memory miss cache; negPerDomain bounds the
	// misses remembered (and fetches attempted) per registrable domain.
	negMaxEntries = 8192
	negPerDomain  = 16
)

func readSettings(cfg *config.Config) (settings, error) {
	r := config.NewReader(cfg.Lookup)
	s := settings{
		mode:         cfg.IconService,
		ttl:          cfg.IconCacheTTL,
		negTTL:       cfg.IconCacheNegTTL,
		fetchTimeout: min(cfg.IconFetchTimeout, maxFetchTimeout),
	}
	tmpl := r.String("WARDEND_ICON_REDIRECT_URL", "")
	s.redirectCode = r.Int("WARDEND_ICON_REDIRECT_CODE", 302, 301, 308)
	s.maxConc = r.Int("WARDEND_ICON_MAX_CONCURRENT", 8, 1, 256)
	s.maxPerIP = r.Int("WARDEND_ICON_MAX_CONCURRENT_PER_IP", 2, 1, 256)
	s.cacheBytes = int64(r.Int("WARDEND_ICON_CACHE_MAX_BYTES", 256<<20, 1<<20, 1<<40))
	s.cacheEntries = r.Int("WARDEND_ICON_CACHE_MAX_ENTRIES", 20000, 10, 10_000_000)
	s.cachePerDomain = r.Int("WARDEND_ICON_CACHE_MAX_PER_DOMAIN", 64, 1, 10_000_000)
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
		f:       &fetcher{client: newSafeClient(st.fetchTimeout, st.deny), deny: st.deny},
		sem:     make(chan struct{}, st.maxConc),
		flights: map[string]*flight{},
		limiter: httpx.NewLimiter(60, 30, d.Config.RateLimitMaxKeys, d.Clock.Now),
		neg:     newNegCache(st.negTTL, negMaxEntries, negPerDomain, d.Clock.Now),
		perIP:   map[string]int{},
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
	neg     *negCache

	mu      sync.Mutex
	flights map[string]*flight
	perIP   map[string]int // flights started per client key

	budgetMu sync.Mutex // serialises cache eviction
}

type flight struct {
	done chan struct{}
}

// quotaRefusedMaxAge is how long a client may keep the 404 given because the
// registrable domain's miss quota is used up. The refusal says nothing about
// this host (the name was never looked at), so it is short and private: it
// must not stay in browsers and shared caches for the days a real miss does.
const quotaRefusedMaxAge = 5 * time.Minute

func (h *handler) quotaRefused(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", fmt.Sprintf("private, max-age=%d", int64(quotaRefusedMaxAge.Seconds())))
	w.WriteHeader(http.StatusNotFound)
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
	name := domain + cacheSuffix
	if h.neg.Has(domain) {
		h.notFound(w, h.s.negTTL)
		return
	}
	if data, ok := h.cached(name); ok {
		h.write(w, data)
		return
	}
	if h.neg.Full(domain) {
		// Too many misses below this registrable domain: do not fetch more.
		h.quotaRefused(w)
		return
	}
	// Cache miss: this costs outbound traffic, so it is rate limited per IP.
	if !h.limiter.AllowIP(r) {
		httpx.WriteError(w, r, nil, httpx.TooManyRequests())
		return
	}
	ip, _ := httpx.ClientIP(r.Context())
	ok, limited := h.fetchOnce(r.Context(), httpx.IPKey(ip), domain, name)
	if limited {
		httpx.WriteError(w, r, nil, httpx.TooManyRequests())
		return
	}
	if !ok {
		if r.Context().Err() == nil {
			if h.neg.Has(domain) {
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
// caller gave up or the global concurrency cap was hit; limited reports that
// the client already has maxPerIP fetches of its own running.
func (h *handler) fetchOnce(ctx context.Context, client, domain, name string) (ok, limited bool) {
	h.mu.Lock()
	fl, running := h.flights[domain]
	if !running {
		if h.perIP[client] >= h.s.maxPerIP {
			h.mu.Unlock()
			return false, true
		}
		select {
		case h.sem <- struct{}{}:
		default:
			h.mu.Unlock()
			return false, false
		}
		h.perIP[client]++
		fl = &flight{done: make(chan struct{})}
		h.flights[domain] = fl
		go func() {
			// Detached from the request so one client hanging up does not
			// fail everyone waiting on this domain; still bounded in time.
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), h.s.fetchTimeout)
			defer cancel()
			// The fetch parses untrusted remote HTML and images: a decoder
			// panic must not end the process, and the flight is still
			// released below so later requests for the domain work.
			app.Protect(h.d.Log, "icon fetch", func() { h.fetchAndStore(fctx, domain, name) })
			h.mu.Lock()
			delete(h.flights, domain)
			h.perIP[client]--
			if h.perIP[client] <= 0 {
				delete(h.perIP, client)
			}
			h.mu.Unlock()
			<-h.sem
			close(fl.done)
		}()
	}
	h.mu.Unlock()
	select {
	case <-fl.done:
		return true, false
	case <-ctx.Done():
		return false, false
	}
}

func (h *handler) fetchAndStore(ctx context.Context, domain, name string) {
	data, _, err := h.f.download(ctx, domain)
	if err != nil {
		// The domain is a site from someone's vault: debug level only.
		h.d.Log.Debug("icon not found", "domain", domain, "blocked", isBlocked(err))
		// Misses are cached in memory, including blocked hosts, so repeated
		// requests for them cost nothing.
		h.neg.Add(domain)
		return
	}
	if _, err := h.d.Files.Put(ctx, storage.IconCache, name, strings.NewReader(string(data)), maxIconBytes); err != nil {
		h.d.Log.Warn("saving icon failed", "err", httpx.LogErr(err))
		return
	}
	h.enforceBudget()
}

// cacheSuffix versions the cache entries. Entries written before every
// format was decoded and re-encoded (plain ".png") may hold bytes that came
// from a remote host unparsed; they are never read and purge deletes them.
// Bump the version whenever sanitizeIcon gets stricter.
const cacheSuffix = ".v2.png"

func currentEntry(name string) bool { return strings.HasSuffix(name, cacheSuffix) }

// expired compares a cache file's modification time with now. Callers pass
// time.Now, not d.Clock: the mtime comes from the operating system's clock
// when the file is written, and comparing it with a different clock (a fake
// one in tests) would be meaningless. The in-memory negative cache has no
// such tie and follows d.Clock.
func expired(mod, now time.Time, ttl time.Duration) bool {
	return ttl > 0 && now.Sub(mod) >= ttl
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
	if err != nil {
		return nil, false
	}
	// A ".v2.png" entry is written only by fetchAndStore from sanitizeIcon's
	// output, so it is served as stored: decoding and encoding it again on
	// every hit would let anyone with a cached 1024x1024 icon spend CPU and
	// memory at will. Only what costs microseconds is re-checked here: the
	// format and, from the header alone, the dimensions.
	if !storedIconOK(b) {
		return nil, false
	}
	return b, true
}

// storedIconOK reports whether b still looks like what sanitizeIcon writes
// (a PNG or JPEG within the dimension limit). It reads headers only.
func storedIconOK(b []byte) bool {
	var cfg image.Config
	var err error
	switch detectImage(b) {
	case "image/png":
		cfg, err = png.DecodeConfig(bytes.NewReader(b))
	case "image/jpeg":
		cfg, err = jpeg.DecodeConfig(bytes.NewReader(b))
	default:
		return false
	}
	return err == nil && dimsOK(cfg.Width, cfg.Height)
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

type cacheLister interface {
	List(storage.Area) ([]storage.FileInfo, error)
}

// enforceBudget evicts the oldest icons until every registrable domain
// holds at most its quota of entries and the cache fits the configured byte
// and entry budget.
func (h *handler) enforceBudget() {
	l, ok := h.d.Files.(cacheLister)
	if !ok {
		return
	}
	h.budgetMu.Lock()
	defer h.budgetMu.Unlock()
	files, err := l.List(storage.IconCache)
	if err != nil {
		h.d.Log.Warn("listing icon cache failed", "err", httpx.LogErr(err))
		return
	}
	sort.Slice(files, func(i, j int) bool { return files[i].ModTime.Before(files[j].ModTime) })
	files = h.enforceDomainQuota(files)
	var total int64
	for _, f := range files {
		total += f.Size
	}
	if total <= h.s.cacheBytes && len(files) <= h.s.cacheEntries {
		return
	}
	n := len(files)
	for _, f := range files {
		if total <= h.s.cacheBytes && n <= h.s.cacheEntries {
			return
		}
		if err := h.d.Files.Delete(storage.IconCache, f.Name); err != nil {
			h.d.Log.Warn("evicting icon failed", "err", httpx.LogErr(err))
			continue
		}
		total -= f.Size
		n--
	}
}

// enforceDomainQuota evicts, oldest first, the entries of a registrable
// domain beyond cachePerDomain and returns the files that remain. The
// cache is keyed by host and anyone can invent sub-domains of a zone they
// control; without the quota one zone could push every other site's icon
// out of the global budget. The domain itself and its "www." name are
// evicted last (exempt): they are the sites people keep in their vaults.
// files must be sorted oldest first.
func (h *handler) enforceDomainQuota(files []storage.FileInfo) []storage.FileInfo {
	count := map[string]int{}
	for _, f := range files {
		if currentEntry(f.Name) {
			count[registrable(strings.TrimSuffix(f.Name, cacheSuffix))]++
		}
	}
	over := false
	for _, n := range count {
		if n > h.s.cachePerDomain {
			over = true
			break
		}
	}
	if !over {
		return files
	}
	gone := map[string]bool{}
	// Two passes over the oldest-first list: names anyone can invent first,
	// the exempt ones only if a domain is still over its quota.
	for _, exemptPass := range []bool{false, true} {
		for _, f := range files {
			if !currentEntry(f.Name) || gone[f.Name] {
				continue
			}
			domain := strings.TrimSuffix(f.Name, cacheSuffix)
			reg := registrable(domain)
			if count[reg] <= h.s.cachePerDomain || exempt(domain, reg) != exemptPass {
				continue
			}
			if err := h.d.Files.Delete(storage.IconCache, f.Name); err != nil {
				h.d.Log.Warn("evicting icon failed", "err", httpx.LogErr(err))
				continue
			}
			gone[f.Name] = true
			count[reg]--
		}
	}
	kept := files[:0]
	for _, f := range files {
		if !gone[f.Name] {
			kept = append(kept, f)
		}
	}
	return kept
}

// purge deletes expired icons and the entries older versions wrote (".miss" files, unversioned names),
// then enforces the cache budget.
func (h *handler) purge(ctx context.Context) error {
	l, ok := h.d.Files.(cacheLister)
	if !ok {
		return nil
	}
	files, err := l.List(storage.IconCache)
	if err != nil {
		return fmt.Errorf("list icon cache: %w", err)
	}
	now := time.Now()
	for _, f := range files {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !currentEntry(f.Name) || expired(f.ModTime, now, h.s.ttl) {
			_ = h.d.Files.Delete(storage.IconCache, f.Name)
		}
	}
	h.enforceBudget()
	return nil
}
