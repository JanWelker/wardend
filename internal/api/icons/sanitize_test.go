package icons

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"testing"
)

// testPNG is a w x h PNG as sanitizeIcon writes one.
func testPNG(w, h int) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for i := range img.Pix {
		img.Pix[i] = byte(i * 7)
	}
	return encodePNG(img)
}

func crc32IEEE(b []byte) uint32 { return crc32.ChecksumIEEE(b) }

// pngChunk builds a chunk with a valid CRC.
// withPNGChunk inserts a chunk before IEND of a clean PNG (the CRC is valid).
func pngChunk(typ string, data []byte) []byte {
	c := make([]byte, 8, 12+len(data))
	binary.BigEndian.PutUint32(c, uint32(len(data)))
	copy(c[4:], typ)
	c = append(c, data...)
	crc := crc32IEEE(c[4:])
	return binary.BigEndian.AppendUint32(c, crc)
}

func withPNGChunk(t *testing.T, clean []byte, typ string, data []byte) []byte {
	t.Helper()
	end := len(clean) - 12 // IEND is the last 12 bytes
	if string(clean[end+4:end+8]) != "IEND" {
		t.Fatal("no IEND")
	}
	out := append([]byte(nil), clean[:end]...)
	out = append(out, pngChunk(typ, data)...)
	return append(out, clean[end:]...)
}

func TestSanitizePNGDropsMetadataAndTrailer(t *testing.T) {
	clean := testPNG(8, 8)
	dirty := withPNGChunk(t, clean, "tEXt", []byte("Comment\x00C2-PAYLOAD"))
	dirty = append(dirty, []byte("TRAILER-AFTER-IEND")...)
	got, ct, ok := sanitizeIcon(dirty)
	if !ok || ct != "image/png" {
		t.Fatalf("sanitize: ok=%v ct=%q", ok, ct)
	}
	if bytes.Contains(got, []byte("C2-PAYLOAD")) || bytes.Contains(got, []byte("TRAILER")) || bytes.Contains(got, []byte("tEXt")) {
		t.Fatal("metadata or trailer survived")
	}
	if !bytes.Equal(got, clean) {
		t.Fatal("a clean image changed")
	}
}

func TestSanitizeRefusals(t *testing.T) {
	huge := func() []byte { // 5000x5000 PNG header only: refused before any pixel is decoded
		b := testPNG(8, 8)
		binary.BigEndian.PutUint32(b[16:], 5000)
		binary.BigEndian.PutUint32(b[20:], 5000)
		binary.BigEndian.PutUint32(b[29:], crc32IEEE(b[12:29]))
		return b
	}()
	cases := map[string][]byte{
		"magic only":    append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 100)...),
		"oversized png": huge,
		"svg":           []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
		"truncated png": testPNG(8, 8)[:40],
		"ico no data":   append([]byte{0, 0, 1, 0, 1, 0}, make([]byte, 40)...),
		"bmp no data":   append([]byte("BM\x00\x00\x00\x00\x00\x00\x00\x00"), make([]byte, 40)...),
		"webp no data":  append([]byte("RIFF\x10\x00\x00\x00WEBP"), make([]byte, 20)...),
		"jpeg no data":  append([]byte("\xff\xd8\xff\xe0"), make([]byte, 40)...),
		"gif no data":   append([]byte("GIF89a"), make([]byte, 40)...),
	}
	for name, in := range cases {
		if _, _, ok := sanitizeIcon(in); ok {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSanitizeJPEGAndGIF(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	for i := range img.Pix {
		img.Pix[i] = byte(i)
	}
	var jb bytes.Buffer
	if err := jpeg.Encode(&jb, img, nil); err != nil {
		t.Fatal(err)
	}
	dirty := append(jb.Bytes(), []byte("TRAILER")...)
	got, ct, ok := sanitizeIcon(dirty)
	if !ok || ct != "image/jpeg" || bytes.Contains(got, []byte("TRAILER")) {
		t.Fatalf("jpeg: ok=%v ct=%q", ok, ct)
	}

	pal := image.NewPaletted(image.Rect(0, 0, 4, 4), color.Palette{color.Black, color.White})
	var gb bytes.Buffer
	if err := gif.Encode(&gb, pal, nil); err != nil {
		t.Fatal(err)
	}
	got, ct, ok = sanitizeIcon(append(gb.Bytes(), []byte("TRAILER")...))
	if !ok || ct != "image/png" || bytes.Contains(got, []byte("TRAILER")) {
		t.Fatalf("gif: ok=%v ct=%q", ok, ct)
	}
	if _, err := png.Decode(bytes.NewReader(got)); err != nil {
		t.Fatalf("gif output is not a PNG: %v", err)
	}
}

// dibBytes is a 32-bit BITMAPINFOHEADER image of w x h; ico adds the AND mask
// and doubles the stored height.
func dibBytes(w, h int, ico bool) []byte {
	b := make([]byte, 40)
	binary.LittleEndian.PutUint32(b[0:], 40)
	binary.LittleEndian.PutUint32(b[4:], uint32(w))
	sh := h
	if ico {
		sh = 2 * h
	}
	binary.LittleEndian.PutUint32(b[8:], uint32(sh))
	binary.LittleEndian.PutUint16(b[12:], 1)
	binary.LittleEndian.PutUint16(b[14:], 32)
	b = append(b, bytes.Repeat([]byte{0x80}, w*h*4)...)
	if ico {
		b = append(b, make([]byte, ((w+31)/32*4)*h)...)
	}
	return b
}

func icoOf(images ...[]byte) []byte {
	n := len(images)
	out := []byte{0, 0, 1, 0, byte(n), 0}
	off := 6 + 16*n
	for _, img := range images {
		d := make([]byte, 16)
		d[0], d[1] = 8, 8
		binary.LittleEndian.PutUint16(d[4:], 1)
		binary.LittleEndian.PutUint16(d[6:], 32)
		binary.LittleEndian.PutUint32(d[8:], uint32(len(img)))
		binary.LittleEndian.PutUint32(d[12:], uint32(off))
		out = append(out, d...)
		off += len(img)
	}
	for _, img := range images {
		out = append(out, img...)
	}
	return out
}

// pixelsOf decodes PNG output and returns the colour of one pixel.
func pixelsOf(t *testing.T, b []byte) image.Image {
	t.Helper()
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("output is not a PNG: %v", err)
	}
	return img
}

func TestSanitizeICO(t *testing.T) {
	small, big := dibBytes(8, 8, true), dibBytes(16, 16, true)
	// Slack inside an entry and bytes after the last one are dropped; the
	// largest image wins and the result is a PNG, not an ICO.
	slack := append(append([]byte(nil), small...), []byte("HIDDEN-IN-ENTRY")...)
	in := append(icoOf(slack, big), []byte("TRAILER")...)
	got, ct, ok := sanitizeIcon(in)
	if !ok || ct != "image/png" || detectImage(got) != "image/png" {
		t.Fatalf("ico: ok=%v ct=%q", ok, ct)
	}
	if b := pixelsOf(t, got).Bounds(); b.Dx() != 16 || b.Dy() != 16 {
		t.Fatalf("kept %v, want the 16x16 image", b)
	}
	if bytes.Contains(got, []byte("HIDDEN")) || bytes.Contains(got, []byte("TRAILER")) {
		t.Fatal("data outside the images survived")
	}
	// Entry pointing past the file.
	bad := icoOf(small)
	binary.LittleEndian.PutUint32(bad[6+8:], 1<<20)
	if _, _, ok := sanitizeIcon(bad); ok {
		t.Fatal("entry beyond the file accepted")
	}
	// An embedded PNG is decoded and encoded again.
	dirtyPNG := withPNGChunk(t, testPNG(8, 8), "zTXt", []byte("PAYLOAD"))
	got, ct, ok = sanitizeIcon(icoOf(dirtyPNG))
	if !ok || ct != "image/png" || bytes.Contains(got, []byte("PAYLOAD")) {
		t.Fatalf("png entry: ok=%v", ok)
	}
	// A bitmap entry whose pixels carry text: the text must not reach the output.
	txt := dibBytes(8, 8, true)
	copy(txt[40:], "C2-PAYLOAD-IN-PIXELS")
	if got, _, ok := sanitizeIcon(icoOf(txt)); !ok || bytes.Contains(got, []byte("C2-PAYLOAD")) {
		t.Fatalf("pixel payload relayed or refused: ok=%v", ok)
	}
}

func TestSanitizeICOMaskAndPalette(t *testing.T) {
	// 1-bit icon, 2 colours: red and blue, AND mask hides the first pixel.
	b := make([]byte, 40)
	binary.LittleEndian.PutUint32(b[0:], 40)
	binary.LittleEndian.PutUint32(b[4:], 2)
	binary.LittleEndian.PutUint32(b[8:], 4) // 2 rows, doubled
	binary.LittleEndian.PutUint16(b[12:], 1)
	binary.LittleEndian.PutUint16(b[14:], 1)
	binary.LittleEndian.PutUint32(b[32:], 2)
	b = append(b,
		0, 0, 255, 0, 255, 0, 0, 0, // palette: red, blue (BGR0)
		0x40, 0, 0, 0, 0x40, 0, 0, 0, // pixel rows bottom-up: index 1 at x=1
		0, 0, 0, 0, 0x80, 0, 0, 0) // mask rows bottom-up: the top row hides x=0
	got, _, ok := sanitizeIcon(icoOf(b))
	if !ok {
		t.Fatal("refused")
	}
	img := pixelsOf(t, got)
	if _, _, _, a := img.At(0, 0).RGBA(); a != 0 {
		t.Fatal("masked pixel is visible")
	}
	if r, g, bl, a := img.At(1, 0).RGBA(); a == 0 || bl == 0 || r != 0 || g != 0 {
		t.Fatalf("pixel (1,0) = %v %v %v %v, want blue", r, g, bl, a)
	}
	if r, _, _, a := img.At(0, 1).RGBA(); a == 0 || r == 0 {
		t.Fatal("pixel (0,1) should be red")
	}
}

func TestSanitizeBMP(t *testing.T) {
	d := dibBytes(8, 8, false)
	copy(d[40:], "C2-PAYLOAD-IN-PIXELS")
	file := append([]byte("BM\x00\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00"), d...)
	got, ct, ok := sanitizeIcon(append(append([]byte(nil), file...), []byte("TRAILER")...))
	if !ok || ct != "image/png" || bytes.Contains(got, []byte("TRAILER")) || bytes.Contains(got, []byte("C2-PAYLOAD")) {
		t.Fatalf("bmp: ok=%v ct=%q", ok, ct)
	}
	if b := pixelsOf(t, got).Bounds(); b.Dx() != 8 || b.Dy() != 8 {
		t.Fatalf("size %v", b)
	}
	if _, _, ok := sanitizeIcon(file[:len(file)-10]); ok {
		t.Fatal("truncated bmp accepted")
	}
	rle := append([]byte(nil), file...)
	rle[14+16] = 1 // compression
	if _, _, ok := sanitizeIcon(rle); ok {
		t.Fatal("compressed bmp accepted")
	}
}

func riffChunk(tag string, body []byte) []byte {
	c := append([]byte(tag), 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(c[4:], uint32(len(body)))
	c = append(c, body...)
	if len(body)%2 == 1 {
		c = append(c, 0)
	}
	return c
}

func webpOf(chunks ...[]byte) []byte {
	body := []byte("WEBP")
	for _, c := range chunks {
		body = append(body, c...)
	}
	out := []byte("RIFF\x00\x00\x00\x00")
	binary.LittleEndian.PutUint32(out[4:], uint32(len(body)))
	return append(out, body...)
}

// Real WebP files: lossless, lossy, lossy with alpha. Animated and garbage
// are refused; nothing is relayed.
func TestSanitizeWebP(t *testing.T) {
	samples := map[string]string{
		"lossless": "UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==",
		"lossy":    "UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA",
		"alpha":    "UklGRkoAAABXRUJQVlA4WAoAAAAQAAAAAAAAAAAAQUxQSAwAAAARBxAR/Q9ERP8DAABWUDggGAAAABQBAJ0BKgEAAQAAAP4AAA3AAP7mtQAAAA==",
	}
	for name, enc := range samples {
		raw, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			t.Fatal(err)
		}
		got, ct, ok := sanitizeIcon(append(raw, []byte("TRAILER")...))
		if !ok || ct != "image/png" || bytes.Contains(got, []byte("TRAILER")) {
			t.Fatalf("%s: ok=%v ct=%q", name, ok, ct)
		}
		if b := pixelsOf(t, got).Bounds(); b.Dx() != 1 || b.Dy() != 1 {
			t.Fatalf("%s: size %v", name, b)
		}
	}
	// A VP8L container with an arbitrary payload instead of a bitstream.
	vp8l := append([]byte{0x2f}, binary.LittleEndian.AppendUint32(nil, 15|15<<14)...)
	vp8l = append(vp8l, []byte("<html>C2-PAYLOAD</html>")...)
	if got, _, ok := sanitizeIcon(webpOf(riffChunk("VP8L", vp8l))); ok {
		t.Fatalf("payload container accepted (%d bytes)", len(got))
	}
	anim := webpOf(riffChunk("VP8X", []byte{0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0}), riffChunk("VP8L", vp8l))
	if _, _, ok := sanitizeIcon(anim); ok {
		t.Fatal("animated WebP accepted")
	}
	rawAnim, _ := base64.StdEncoding.DecodeString("UklGRlIAAABXRUJQVlA4WAoAAAASAAAAAAAAAAAAQU5JTQYAAAD/////AABBTk1GJgAAAAAAAAAAAAAAAAAAAGQAAAJWUDhMDQAAAC8AAAAQBxAREYiI/gcA")
	if _, _, ok := sanitizeIcon(rawAnim); ok {
		t.Fatal("animated WebP file accepted")
	}
}

// Output never exceeds the stored-icon limit, however it is produced.
func TestSanitizeOutputBounded(t *testing.T) {
	noisy := image.NewNRGBA(image.Rect(0, 0, 600, 600))
	x := uint32(1)
	for i := range noisy.Pix {
		x = x*1664525 + 1013904223
		noisy.Pix[i] = byte(x >> 24)
	}
	if out := encodePNG(noisy); len(out) <= maxIconBytes {
		t.Skip("test image compresses below the limit")
	} else if _, _, ok := sanitizeIcon(out); ok {
		t.Fatal("output above maxIconBytes accepted")
	}
}

// Whatever the remote sends, sanitizeIcon neither panics nor returns more than
// the limit, and the content type matches the bytes it returns.
func FuzzSanitizeIcon(f *testing.F) {
	f.Add(testPNG(4, 4))
	f.Add(icoOf(dibBytes(4, 4, true)))
	f.Add(append([]byte("BM\x00\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00"), dibBytes(4, 4, false)...))
	f.Add(webpOf(riffChunk("VP8L", append([]byte{0x2f, 3, 0xc0, 0, 0}, make([]byte, 8)...))))
	for _, enc := range []string{"UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==", "UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA"} {
		raw, _ := base64.StdEncoding.DecodeString(enc)
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > maxIconBytes {
			return
		}
		out, ct, ok := sanitizeIcon(in)
		if !ok {
			return
		}
		if len(out) > maxIconBytes || detectImage(out) != ct {
			t.Fatalf("bad output: %d bytes, %q vs %q", len(out), ct, detectImage(out))
		}
	})
}

func TestCurrentEntry(t *testing.T) {
	for name, want := range map[string]bool{
		"example.com.v2.png": true,
		"example.com.png":    false,
		"example.com.miss":   false,
		"a.v2.png.png":       false,
	} {
		if currentEntry(name) != want {
			t.Errorf("currentEntry(%q) != %v", name, want)
		}
	}
}

// Fuzz targets per decoder path. Each must never panic, and must return PNG.
func fuzzDecoder(f *testing.F, decode func([]byte) []byte, seeds ...[]byte) {
	f.Helper()
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > maxIconBytes {
			return
		}
		if out := decode(in); out != nil && detectImage(out) != "image/png" {
			t.Fatalf("decoder output is not a PNG")
		}
	})
}

func FuzzDecodeICO(f *testing.F) {
	fuzzDecoder(f, decodeICO, icoOf(dibBytes(4, 4, true)), icoOf(testPNG(4, 4)), icoOf(dibBytes(4, 4, true), testPNG(8, 8)))
}

func FuzzDecodeBMP(f *testing.F) {
	fuzzDecoder(f, decodeBMP, append([]byte("BM\x00\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00"), dibBytes(4, 4, false)...))
}

func FuzzDecodeWebP(f *testing.F) {
	var seeds [][]byte
	for _, enc := range []string{
		"UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==",
		"UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA",
		"UklGRkoAAABXRUJQVlA4WAoAAAAQAAAAAAAAAAAAQUxQSAwAAAARBxAR/Q9ERP8DAABWUDggGAAAABQBAJ0BKgEAAQAAAP4AAA3AAP7mtQAAAA==",
	} {
		raw, _ := base64.StdEncoding.DecodeString(enc)
		seeds = append(seeds, raw)
	}
	fuzzDecoder(f, decodeWebP, seeds...)
}
