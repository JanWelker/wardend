package icons_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/icons"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/testutil"
)

var pngBytes = func() []byte {
	img := image.NewNRGBA(image.Rect(0, 0, 8, 8))
	for i := range img.Pix {
		img.Pix[i] = byte(i * 7)
	}
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&buf, img); err != nil {
		panic(err)
	}
	return buf.Bytes()
}()

func fakeNet(t *testing.T, h http.Handler, private ...string) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(h)
	u, _ := url.Parse(ts.URL)
	restore := icons.UseFakeNet(u.Port(), private...)
	t.Cleanup(func() { restore(); ts.Close() })
	return ts
}

func siteMux(hits *atomic.Int32) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<html><head><link rel="icon" sizes="32x32" href="/icon32.png"></head><body></body></html>`)
	})
	mux.HandleFunc("/icon32.png", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Write(pngBytes)
	})
	return mux
}

// ---- handler tests through the real server ----

func newIconServer(t *testing.T, mut func(*config.Config)) *testutil.Server {
	return testutil.NewServer(t, func(c *config.Config) {
		c.IconService = "internal"
		c.IconCacheTTL = time.Hour
		c.IconCacheNegTTL = time.Hour
		if mut != nil {
			mut(c)
		}
	})
}

// reply is the part of an HTTP answer the tests look at; get reads and closes
// the body so callers never hold an open *http.Response.
type reply struct {
	StatusCode int
	Header     http.Header
}

func get(t *testing.T, srv *testutil.Server, path string) (r *reply, body []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+path, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return &reply{StatusCode: resp.StatusCode, Header: resp.Header}, b
}

func TestHandlerIconAndCache(t *testing.T) {
	var hits atomic.Int32
	fakeNet(t, siteMux(&hits))
	srv := newIconServer(t, nil)
	resp, body := get(t, srv, "/icons/Icons.Example.com/icon.png")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/png" || len(body) != len(pngBytes) {
		t.Fatalf("status %d ct %q len %d", resp.StatusCode, resp.Header.Get("Content-Type"), len(body))
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'none'") ||
		!strings.Contains(resp.Header.Get("Cache-Control"), "max-age=3600") {
		t.Fatalf("headers: %v", resp.Header)
	}
	n := hits.Load()
	resp, _ = get(t, srv, "/icons/icons.example.com/icon.png")
	if resp.StatusCode != http.StatusOK || hits.Load() != n {
		t.Fatalf("second request must come from cache (hits %d -> %d)", n, hits.Load())
	}
}

func TestHandlerNegativeCache(t *testing.T) {
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { hits.Add(1); http.NotFound(w, r) })
	fakeNet(t, mux)
	srv := newIconServer(t, nil)
	resp, _ := get(t, srv, "/icons/nothing.example.com/icon.png")
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(resp.Header.Get("Cache-Control"), "max-age=3600") {
		t.Fatalf("status %d cc %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	n := hits.Load()
	if n == 0 {
		t.Fatal("expected upstream attempts")
	}
	if resp, _ = get(t, srv, "/icons/nothing.example.com/icon.png"); resp.StatusCode != http.StatusNotFound || hits.Load() != n {
		t.Fatalf("negative cache not used: status %d hits %d -> %d", resp.StatusCode, n, hits.Load())
	}
	// The negative cache follows the server clock: after its TTL the
	// domain is tried again.
	srv.Clock.Advance(time.Hour)
	get(t, srv, "/icons/nothing.example.com/icon.png")
	if hits.Load() == n {
		t.Fatal("negative cache entry did not expire with the server clock")
	}
}

func TestHandlerRejectsBadDomainsWithoutOutbound(t *testing.T) {
	var hits atomic.Int32
	fakeNet(t, siteMux(&hits))
	srv := newIconServer(t, nil)
	for _, d := range []string{"127.0.0.1", "localhost", "%5B::1%5D", "2130706433", "example.com%3A8080", "a%2Fb.example.com",
		"user%40example.com", "..", "%2e%2e", "example", "169.254.169.254"} {
		resp, _ := get(t, srv, "/icons/"+d+"/icon.png")
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d", d, resp.StatusCode)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("outbound request made for invalid domain")
	}
}

func TestHandlerPrivateHostNotFetched(t *testing.T) {
	var hits atomic.Int32
	fakeNet(t, siteMux(&hits), "intranet-app.example.com")
	srv := newIconServer(t, nil)
	if resp, _ := get(t, srv, "/icons/intranet-app.example.com/icon.png"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatal("request reached private host")
	}
}

func TestHandlerDenyRegex(t *testing.T) {
	var hits atomic.Int32
	fakeNet(t, siteMux(&hits))
	srv := newIconServer(t, func(c *config.Config) {
		base := c.Lookup
		c.Lookup = func(k string) (string, bool) {
			if k == "WARDEND_ICON_DENY_REGEX" {
				return `\.blocked\.example\.com$`, true
			}
			return base(k)
		}
	})
	if resp, _ := get(t, srv, "/icons/x.blocked.example.com/icon.png"); resp.StatusCode != http.StatusNotFound || hits.Load() != 0 {
		t.Fatalf("deny regex not applied: %d hits %d", resp.StatusCode, hits.Load())
	}
	if resp, _ := get(t, srv, "/icons/ok.example.com/icon.png"); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestHandlerNoneMode(t *testing.T) {
	var hits atomic.Int32
	fakeNet(t, siteMux(&hits))
	srv := newIconServer(t, func(c *config.Config) { c.IconService = "none" })
	if resp, _ := get(t, srv, "/icons/icons.example.com/icon.png"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatal("none mode made an outbound request")
	}
}

func lookupWith(c *config.Config, kv map[string]string) {
	base := c.Lookup
	c.Lookup = func(k string) (string, bool) {
		if v, ok := kv[k]; ok {
			return v, true
		}
		return base(k)
	}
}

func TestHandlerRedirectMode(t *testing.T) {
	var hits atomic.Int32
	fakeNet(t, siteMux(&hits))
	srv := newIconServer(t, func(c *config.Config) {
		lookupWith(c, map[string]string{"WARDEND_ICON_REDIRECT_URL": "duckduckgo", "WARDEND_ICON_REDIRECT_CODE": "307"})
	})
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(srv.URL + "/icons/Icons.Example.com/icon.png")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != "https://icons.duckduckgo.com/ip3/icons.example.com.ico" {
		t.Fatalf("status %d loc %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, _ = get(t, srv, "/icons/127.0.0.1/icon.png")
	if hits.Load() != 0 {
		t.Fatal("redirect mode fetched")
	}
}

func TestBadRedirectConfig(t *testing.T) {
	for _, v := range []string{"http://x/{}", "https://x/", "https://x/{}{}", "ftp://x/{}"} {
		c := config.Default()
		lookupWith(c, map[string]string{"WARDEND_ICON_REDIRECT_URL": v})
		if _, err := icons.ReadSettingsForTest(c); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}

func TestSingleFlightAndConcurrencyCap(t *testing.T) {
	release := make(chan struct{})
	var inflight, active, maxActive atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		inflight.Add(1)
		n := active.Add(1)
		for {
			m := maxActive.Load()
			if n <= m || maxActive.CompareAndSwap(m, n) {
				break
			}
		}
		<-release
		active.Add(-1)
		http.NotFound(w, r)
	})
	fakeNet(t, mux)
	srv := newIconServer(t, func(c *config.Config) { lookupWith(c, map[string]string{"WARDEND_ICON_MAX_CONCURRENT": "1"}) })
	done := make(chan int, 3)
	for i := 0; i < 2; i++ { // same domain: de-duplicated
		go func() { resp, _ := get(t, srv, "/icons/same.example.com/icon.png"); done <- resp.StatusCode }()
	}
	deadline := time.Now().Add(3 * time.Second)
	for inflight.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	// other domain while the only slot is taken: refused, not queued
	resp, _ := get(t, srv, "/icons/other.example.com/icon.png")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", resp.StatusCode)
	}
	close(release)
	for i := 0; i < 2; i++ {
		if s := <-done; s != 404 {
			t.Fatalf("status %d", s)
		}
	}
	// Two clients and a second domain were served by ONE flight: the
	// upstream never saw two requests at the same time.
	if m := maxActive.Load(); m != 1 {
		t.Fatalf("max concurrent upstream requests = %d, want 1", m)
	}
}

// The endpoint serves the image, not the remote bytes: a PNG with a metadata
// chunk and data after IEND comes out without either, and still decodes.
func TestHandlerServesOnlyTheImage(t *testing.T) {
	payload := []byte("C2-PAYLOAD:arbitrary attacker data relayed by the vault server")
	end := len(pngBytes) - 12
	chunk := append([]byte{0, 0, 0, byte(len(payload))}, []byte("tEXt")...)
	chunk = append(chunk, payload...)
	chunk = binary.BigEndian.AppendUint32(chunk, crc32.ChecksumIEEE(chunk[4:]))
	dirty := append(append(append([]byte(nil), pngBytes[:end]...), chunk...), pngBytes[end:]...)
	dirty = append(dirty, []byte("TRAILER-AFTER-END:")...)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.Write(dirty)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<html><head></head><body></body></html>`)
	})
	fakeNet(t, mux)
	srv := newIconServer(t, nil)
	r, body := get(t, srv, "/icons/attacker.example/icon.png")
	if r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("status %d type %q", r.StatusCode, r.Header.Get("Content-Type"))
	}
	if bytes.Contains(body, payload) || bytes.Contains(body, []byte("TRAILER-AFTER-END")) {
		t.Fatalf("icon served with attacker metadata/trailer intact (%d bytes)", len(body))
	}
	if _, err := png.Decode(bytes.NewReader(body)); err != nil {
		t.Fatalf("served icon is not a PNG: %v", err)
	}
	for _, h := range []string{"X-Content-Type-Options", "Content-Security-Policy"} {
		if r.Header.Get(h) == "" {
			t.Errorf("header %s missing", h)
		}
	}
}

// A container format is decoded, not relayed: an owner of a domain cannot make
// this origin serve chosen bytes inside a WebP bitstream, a BMP or an ICO
// bitmap.
func TestHandlerDoesNotRelayUndecodedBytes(t *testing.T) {
	payload := []byte("<html><script>alert(document.domain)</script>C2-PAYLOAD relayed by the vault origin</html>")
	bits := binary.LittleEndian.AppendUint32([]byte{0x2f}, uint32(15)|uint32(15)<<14)
	bits = append(bits, payload...)
	if len(bits)%2 == 1 {
		bits = append(bits, ' ')
	}
	chunk := binary.LittleEndian.AppendUint32([]byte("VP8L"), uint32(len(bits)))
	chunk = append(chunk, bits...)
	body := append([]byte("WEBP"), chunk...)
	webp := binary.LittleEndian.AppendUint32([]byte("RIFF"), uint32(len(body)))
	webp = append(webp, body...)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.Write(webp)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<html><head></head><body></body></html>`)
	})
	fakeNet(t, mux)
	srv := newIconServer(t, nil)
	r, got := get(t, srv, "/icons/attacker.example/icon.png")
	if r.StatusCode == http.StatusOK || bytes.Contains(got, payload) {
		t.Fatalf("attacker bytes relayed inside a WebP container: status %d, %d bytes", r.StatusCode, len(got))
	}
}

// An entry cached by an earlier version (unversioned name, possibly holding
// bytes that were never decoded) is not served; the icon is fetched again.
func TestCacheIgnoresEntriesFromBeforeVersioning(t *testing.T) {
	var hits atomic.Int32
	fakeNet(t, siteMux(&hits))
	srv := newIconServer(t, nil)
	old := []byte("RIFF\x10\x00\x00\x00WEBPVP8L-old-unparsed-bytes")
	if _, err := srv.Deps.Files.Put(context.Background(), storage.IconCache, "old.example.com.png", bytes.NewReader(old), 1<<20); err != nil {
		t.Fatal(err)
	}
	r, got := get(t, srv, "/icons/old.example.com/icon.png")
	if r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "image/png" || bytes.Contains(got, []byte("old-unparsed")) {
		t.Fatalf("status %d type %q", r.StatusCode, r.Header.Get("Content-Type"))
	}
	if hits.Load() == 0 {
		t.Fatal("the old entry was served instead of fetching again")
	}
}
