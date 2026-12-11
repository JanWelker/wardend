package web

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/httpx"
)

// static serves the web vault directory. A nil fsys means disabled.
type static struct {
	ancestors string // WARDEND_ALLOWED_IFRAME_ANCESTORS, extra frame-ancestors sources
	fsys      fs.FS
	root      *os.Root
}

func newStatic(d *app.Deps) *static {
	s := &static{ancestors: d.Config.AllowedIframeAncestors}
	if !d.Config.WebVaultEnabled {
		return s
	}
	root, err := os.OpenRoot(d.Config.WebVaultDir)
	if err != nil {
		d.Log.Warn("web vault directory not usable, serving the API only", "dir", d.Config.WebVaultDir, "err", err)
		return s
	}
	s.root = root
	s.fsys = root.FS()
	if _, err := fs.Stat(s.fsys, "index.html"); err != nil {
		d.Log.Warn("web vault directory has no index.html", "dir", d.Config.WebVaultDir)
	}
	return s
}

// maxConnectorBytes bounds a connector page read for hashing (the shipped ones are under 8 KiB).
const maxConnectorBytes = 256 << 10

// hashed matches build-fingerprinted asset names (main.0123456789abcdef.js).
var hashed = regexp.MustCompile(`[.-][0-9a-f]{8,}\.(js|mjs|css|wasm|woff2?|ttf|otf|png|jpe?g|gif|svg|webp|ico|json|map)$`)

var mimeTypes = map[string]string{
	".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8",
	".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8", ".json": "application/json", ".map": "application/json",
	".wasm": "application/wasm", ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg",
	".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp", ".ico": "image/x-icon",
	".woff": "font/woff", ".woff2": "font/woff2", ".ttf": "font/ttf", ".otf": "font/otf",
	".txt": "text/plain; charset=utf-8", ".webmanifest": "application/manifest+json", ".xml": "application/xml",
	".mp3": "audio/mpeg", ".ogg": "audio/ogg", ".wav": "audio/wav", ".pdf": "application/pdf",
}

func contentType(name string) string {
	ext := strings.ToLower(path.Ext(name))
	if t, ok := mimeTypes[ext]; ok {
		return t
	}
	if t := mime.TypeByExtension(ext); t != "" {
		return t
	}
	return "application/octet-stream" // never let the browser sniff
}

// cleanName maps a request path to a name inside the vault directory, or ""
// if the path must not be served: dotfile segments, empty or ".." segments,
// backslashes, NULs and trailing slashes (directories) are all refused.
func cleanName(p string) string {
	if p == "/" {
		return "index.html"
	}
	if !strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || strings.ContainsAny(p, "\\\x00") {
		return ""
	}
	name := p[1:]
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || strings.HasPrefix(seg, ".") {
			return ""
		}
	}
	if !fs.ValidPath(name) {
		return ""
	}
	return name
}

func notFound(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	for _, pre := range []string{"/api/", "/identity/", "/notifications/", "/icons/", "/admin/", "/events/", "/attachments/"} {
		if strings.HasPrefix(p, pre) {
			httpx.WriteError(w, r, nil, httpx.NotFound(""))
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	fmt.Fprintln(w, "Not Found")
}

func (s *static) serve(w http.ResponseWriter, r *http.Request) {
	if s.fsys == nil || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		notFound(w, r)
		return
	}
	name := cleanName(r.URL.Path)
	if name == "" {
		notFound(w, r)
		return
	}
	f, err := s.fsys.Open(name)
	if err != nil {
		// Missing, a symlink leaving the directory (os.Root refuses it) or
		// unreadable: all the same 404. No SPA fallback: the web vault uses
		// hash routes, and upstream answers missing assets with 404 too.
		notFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	rs, ok := f.(interface {
		Read([]byte) (int, error)
		Seek(int64, int) (int64, error)
	})
	if err != nil || !st.Mode().IsRegular() || !ok {
		notFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", contentType(name))
	h.Set("ETag", `W/"`+strconv.FormatInt(st.Size(), 16)+"-"+strconv.FormatInt(st.ModTime().UnixNano(), 16)+`"`)
	switch {
	case name == "index.html" || strings.HasSuffix(name, ".html"):
		h.Set("Cache-Control", "no-cache")
	case hashed.MatchString(name):
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	default:
		h.Set("Cache-Control", "public, max-age=3600")
	}
	if isConnector(name) {
		// Small static pages; read them to hash any inline script.
		page, err := io.ReadAll(io.LimitReader(f, maxConnectorBytes+1))
		if err != nil || len(page) > maxConnectorBytes {
			notFound(w, r)
			return
		}
		csp, xfo := connectorHeaders(name, page, s.ancestors)
		h.Set("Content-Security-Policy", csp)
		if xfo != "" {
			h.Set("X-Frame-Options", xfo)
		} else {
			h.Del("X-Frame-Options") // CSP frame-ancestors decides; DENY/SAMEORIGIN would block the clients
		}
		http.ServeContent(w, r, name, st.ModTime(), bytes.NewReader(page))
		return
	}
	http.ServeContent(w, r, name, st.ModTime(), rs)
}
