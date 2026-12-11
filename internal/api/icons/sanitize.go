package icons

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"math"
)

// Everything the server stores and serves as an icon passes sanitizeIcon. The
// remote file is never relayed: raster formats are decoded and encoded again,
// and the container formats the standard library cannot decode (ICO, BMP,
// WebP) are parsed structurally and rebuilt from the parts that make up the
// image. Metadata chunks, comments, trailing bytes and unused container space
// are dropped, so a domain the caller controls cannot use this server as a
// relay for arbitrary data, and the bytes served match what was validated.
//
// Bounds: the compressed input is at most maxIconBytes (the fetch limit);
// width and height are checked from the header before any pixel is decoded
// (maxIconDim), so a small file cannot expand into a large bitmap, and the
// output must fit maxIconBytes again.
const (
	maxIconDim = 1024
	maxICOImgs = 16
)

// sanitizeIcon returns the clean bytes and content type of the image in b, or
// false when b is not a valid image of an accepted format. SVG is not accepted.
func sanitizeIcon(b []byte) (clean []byte, contentType string, ok bool) {
	var out []byte
	ct := detectImage(b)
	switch ct {
	case "image/png":
		out = reencodePNG(b)
	case "image/jpeg":
		out = reencodeJPEG(b)
	case "image/gif":
		out, ct = reencodeGIF(b), "image/png"
	case "image/x-icon":
		out = rebuildICO(b)
	case "image/bmp":
		out = rebuildBMP(b)
	case "image/webp":
		out = rebuildWebP(b)
	default:
		return nil, "", false
	}
	if len(out) == 0 || len(out) > maxIconBytes {
		return nil, "", false
	}
	return out, ct, true
}

// leInt32 reads a signed little-endian 32-bit field.
func leInt32(b []byte) int {
	v := int(binary.LittleEndian.Uint32(b))
	if v >= 1<<31 {
		v -= 1 << 32
	}
	return v
}

// le32 converts a length that is bounded by the icon size limit to a field value.
func le32(n int) uint32 { return uint32(n & math.MaxUint32) }

func dimsOK(w, h int) bool { return w >= 1 && h >= 1 && w <= maxIconDim && h <= maxIconDim }

func encodePNG(img image.Image) []byte {
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&buf, img); err != nil {
		return nil
	}
	return buf.Bytes()
}

func reencodePNG(b []byte) []byte {
	cfg, err := png.DecodeConfig(bytes.NewReader(b))
	if err != nil || !dimsOK(cfg.Width, cfg.Height) {
		return nil
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	return encodePNG(img)
}

func reencodeJPEG(b []byte) []byte {
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(b))
	if err != nil || !dimsOK(cfg.Width, cfg.Height) {
		return nil
	}
	img, err := jpeg.Decode(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 90}); err != nil {
		return nil
	}
	return buf.Bytes()
}

// reencodeGIF keeps the first frame only, as PNG.
func reencodeGIF(b []byte) []byte {
	cfg, err := gif.DecodeConfig(bytes.NewReader(b))
	if err != nil || !dimsOK(cfg.Width, cfg.Height) {
		return nil
	}
	img, err := gif.Decode(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	return encodePNG(img)
}

// dib is a validated BITMAPINFOHEADER image.
type dib struct {
	w, h      int // h is the image height (half of the header's in an ICO)
	bpp       int
	palette   int // palette entries
	imageSize int // header + palette + pixels (+ mask in an ICO)
}

// parseDIB validates the 40-byte BITMAPINFOHEADER at the start of b and
// computes the exact size of the image it describes. ico says the height
// covers an XOR bitmap plus a 1-bit AND mask (icon directories).
func parseDIB(b []byte, ico bool) (dib, bool) {
	if len(b) < 40 || binary.LittleEndian.Uint32(b[0:]) != 40 {
		return dib{}, false
	}
	w, h := leInt32(b[4:]), leInt32(b[8:])
	planes := binary.LittleEndian.Uint16(b[12:])
	bpp := int(binary.LittleEndian.Uint16(b[14:]))
	comp := binary.LittleEndian.Uint32(b[16:])
	used := int(binary.LittleEndian.Uint32(b[32:]))
	if h < 0 && !ico { // top-down BMP
		h = -h
	}
	if ico {
		if h%2 != 0 {
			return dib{}, false
		}
		h /= 2
	}
	if planes != 1 || comp != 0 || !dimsOK(w, h) {
		return dib{}, false
	}
	switch bpp {
	case 1, 4, 8, 16, 24, 32:
	default:
		return dib{}, false
	}
	pal := 0
	if bpp <= 8 {
		pal = 1 << bpp
		if used != 0 {
			if used > pal {
				return dib{}, false
			}
			pal = used
		}
	} else if used != 0 {
		return dib{}, false
	}
	size := 40 + pal*4 + ((w*bpp+31)/32*4)*h
	if ico {
		size += ((w + 31) / 32 * 4) * h
	}
	return dib{w: w, h: h, bpp: bpp, palette: pal, imageSize: size}, true
}

// rebuildICO keeps the directory and the exact image data of each entry; PNG
// entries are re-encoded, bitmap entries are checked against their header and
// cut to their computed size.
func rebuildICO(b []byte) []byte {
	if len(b) < 6 || binary.LittleEndian.Uint16(b[0:]) != 0 || binary.LittleEndian.Uint16(b[2:]) != 1 {
		return nil
	}
	n := int(binary.LittleEndian.Uint16(b[4:]))
	if n < 1 || n > maxICOImgs || len(b) < 6+16*n {
		return nil
	}
	type entry struct {
		dir  [16]byte
		data []byte
	}
	var es []entry
	for i := 0; i < n; i++ {
		d := b[6+16*i : 6+16*i+16]
		size := int(binary.LittleEndian.Uint32(d[8:]))
		off := int(binary.LittleEndian.Uint32(d[12:]))
		if size < 8 || off < 6+16*n || off > len(b) || size > len(b)-off {
			return nil
		}
		img := b[off : off+size]
		var e entry
		var w, h int
		if bytes.HasPrefix(img, []byte("\x89PNG\r\n\x1a\n")) {
			data := reencodePNG(img)
			if data == nil {
				return nil
			}
			cfg, err := png.DecodeConfig(bytes.NewReader(data))
			if err != nil {
				return nil
			}
			e.data, w, h = data, cfg.Width, cfg.Height
		} else {
			di, ok := parseDIB(img, true)
			if !ok || len(img) < di.imageSize {
				return nil
			}
			e.data, w, h = img[:di.imageSize], di.w, di.h
		}
		if w < 256 {
			e.dir[0] = byte(w & 0xff)
		}
		if h < 256 {
			e.dir[1] = byte(h & 0xff)
		}
		e.dir[2] = d[2] // color count, informational
		binary.LittleEndian.PutUint16(e.dir[4:], binary.LittleEndian.Uint16(d[4:]))
		binary.LittleEndian.PutUint16(e.dir[6:], binary.LittleEndian.Uint16(d[6:]))
		binary.LittleEndian.PutUint32(e.dir[8:], le32(len(e.data)))
		es = append(es, e)
	}
	out := []byte{0, 0, 1, 0, byte(n), byte(n >> 8)}
	off := 6 + 16*n
	for i := range es {
		binary.LittleEndian.PutUint32(es[i].dir[12:], uint32(off))
		off += len(es[i].data)
	}
	for _, e := range es {
		out = append(out, e.dir[:]...)
	}
	for _, e := range es {
		out = append(out, e.data...)
	}
	return out
}

// rebuildBMP validates the file and DIB headers and cuts the file to the exact
// size of the bitmap.
func rebuildBMP(b []byte) []byte {
	if len(b) < 54 || b[0] != 'B' || b[1] != 'M' {
		return nil
	}
	di, ok := parseDIB(b[14:], false)
	if !ok || int(binary.LittleEndian.Uint32(b[10:])) != 14+40+di.palette*4 {
		return nil
	}
	total := 14 + di.imageSize
	if len(b) < total {
		return nil
	}
	out := append([]byte(nil), b[:total]...)
	copy(out[6:10], []byte{0, 0, 0, 0})
	binary.LittleEndian.PutUint32(out[2:], le32(total))
	return out
}

// rebuildWebP accepts a still image (lossy VP8, lossless VP8L, or VP8X with an
// optional ALPH) and rewrites the RIFF container without metadata chunks
// (ICCP, EXIF, XMP, unknown) or trailing data. Animations are refused. The
// compressed bitstream is only checked for its header; the standard library
// has no WebP decoder and a new dependency is not worth one icon format.
func rebuildWebP(b []byte) []byte {
	if len(b) < 20 {
		return nil
	}
	end := 8 + int(binary.LittleEndian.Uint32(b[4:]))
	if end > len(b) || end < 20 {
		return nil
	}
	b = b[:end]
	var vp8x, alph, bits []byte
	var bitsTag string
	for p := 12; p < len(b); {
		if p+8 > len(b) {
			return nil
		}
		tag, n := string(b[p:p+4]), int(binary.LittleEndian.Uint32(b[p+4:]))
		if n < 0 || p+8+n > len(b) {
			return nil
		}
		body := b[p+8 : p+8+n]
		p += 8 + n + n%2
		switch tag {
		case "VP8X":
			if vp8x != nil || len(body) != 10 || body[0]&0x02 != 0 {
				return nil
			}
			if cw, ch := 1+int(body[4])|int(body[5])<<8|int(body[6])<<16, 1+int(body[7])|int(body[8])<<8|int(body[9])<<16; !dimsOK(cw, ch) {
				return nil
			}
			vp8x = body
		case "ALPH":
			if alph != nil {
				return nil
			}
			alph = body
		case "VP8 ", "VP8L":
			if bits != nil {
				return nil
			}
			bits, bitsTag = body, tag
		case "ANIM", "ANMF":
			return nil
		}
	}
	if bits == nil || (alph != nil && (vp8x == nil || bitsTag != "VP8 ")) {
		return nil
	}
	var w, h int
	switch bitsTag {
	case "VP8 ":
		if len(bits) < 10 || bits[0]&1 != 0 || bits[3] != 0x9d || bits[4] != 0x01 || bits[5] != 0x2a {
			return nil
		}
		w, h = int(binary.LittleEndian.Uint16(bits[6:])&0x3fff), int(binary.LittleEndian.Uint16(bits[8:])&0x3fff)
	default:
		if len(bits) < 5 || bits[0] != 0x2f {
			return nil
		}
		v := binary.LittleEndian.Uint32(bits[1:])
		w, h = int(v&0x3fff)+1, int(v>>14&0x3fff)+1
	}
	if !dimsOK(w, h) {
		return nil
	}
	chunk := func(tag string, body []byte) []byte {
		c := append([]byte(tag), 0, 0, 0, 0)
		binary.LittleEndian.PutUint32(c[4:], le32(len(body)))
		c = append(c, body...)
		if len(body)%2 == 1 {
			c = append(c, 0)
		}
		return c
	}
	body := []byte("WEBP")
	if vp8x != nil {
		nv := append([]byte(nil), vp8x...)
		nv[0] &= 0x10 // keep the alpha flag only
		if alph != nil {
			nv[0] |= 0x10
		}
		body = append(body, chunk("VP8X", nv)...)
	}
	if alph != nil {
		body = append(body, chunk("ALPH", alph)...)
	}
	body = append(body, chunk(bitsTag, bits)...)
	out := []byte("RIFF\x00\x00\x00\x00")
	binary.LittleEndian.PutUint32(out[4:], le32(len(body)))
	return append(out, body...)
}
