package icons_test

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/JanWelker/wardend/internal/storage"
)

// largeIcon is a 1024x1024 PNG, the biggest the sanitiser accepts, that
// compresses to a few KiB. It is encoded with the fastest setting, so a
// re-encode with best compression would produce different bytes.
func largeIcon(tb testing.TB) []byte {
	tb.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 1024, 1024))
	for y := range 1024 {
		for x := range 1024 {
			img.SetNRGBA(x, y, color.NRGBA{uint8((x + y) / 64 * 16), uint8(x / 128 * 30), uint8(y / 128 * 30), 255})
		}
	}
	var buf bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(&buf, img); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

// A cached icon is served exactly as stored: a hit does not decode and
// encode the image again.
func TestCacheHitServesStoredBytes(t *testing.T) {
	srv := newIconServer(t, nil)
	stored := largeIcon(t)
	if _, err := srv.Deps.Files.Put(context.Background(), storage.IconCache, "hit.example.com.v2.png", bytes.NewReader(stored), 1<<20); err != nil {
		t.Fatal(err)
	}
	r, got := get(t, srv, "/icons/hit.example.com/icon.png")
	if r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("status %d type %q", r.StatusCode, r.Header.Get("Content-Type"))
	}
	if !bytes.Equal(got, stored) {
		t.Fatalf("hit served %d bytes, stored %d: the entry was encoded again", len(got), len(stored))
	}
}

// An entry that is not an image of a format the sanitiser writes is not
// served (and not decoded): the icon is fetched again instead.
func TestCacheHitRejectsForeignEntry(t *testing.T) {
	srv := newIconServer(t, nil)
	for name, data := range map[string][]byte{
		"text.example.com.v2.png": []byte("<html>not an image</html>"),
		"webp.example.com.v2.png": []byte("RIFF\x10\x00\x00\x00WEBPVP8L-unparsed"),
	} {
		if _, err := srv.Deps.Files.Put(context.Background(), storage.IconCache, name, bytes.NewReader(data), 1<<20); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"text", "webp"} {
		// Nothing is reachable (no fake network): the fetch fails, which
		// answers 404 or 503, never the stored bytes.
		r, body := get(t, srv, "/icons/"+d+".example.com/icon.png")
		if r.StatusCode == http.StatusOK || bytes.Contains(body, []byte("unparsed")) || bytes.Contains(body, []byte("not an image")) {
			t.Fatalf("%s: status %d, foreign entry served", d, r.StatusCode)
		}
	}
}

// BenchmarkIconCacheHit measures a cache hit on the largest accepted icon
// (handler only, no network). A hit reads the file and checks its header.
func BenchmarkIconCacheHit(b *testing.B) {
	srv := newIconServer(b, nil)
	stored := largeIcon(b)
	if _, err := srv.Deps.Files.Put(context.Background(), storage.IconCache, "bench.example.com.v2.png", bytes.NewReader(stored), 1<<20); err != nil {
		b.Fatal(err)
	}
	h := srv.Server.Config.Handler
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/icons/bench.example.com/icon.png", http.NoBody))
		if rec.Code != http.StatusOK {
			b.Fatal(rec.Code)
		}
	}
}
