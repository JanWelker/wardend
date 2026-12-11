package icons

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
)

// BMP and ICO decoding. The standard library has neither, and the bitmap
// variants that matter for favicons are few: an uncompressed
// BITMAPINFOHEADER image at 1, 4, 8, 16 (5-5-5), 24 or 32 bits. Anything else
// (RLE, bit fields, OS/2 headers) is refused. Sizes are validated against the
// data actually present before a pixel is read, and width and height are
// limited (dimsOK) first, so the output is at most maxIconDim squared.

// dib is a validated BITMAPINFOHEADER image.
type dib struct {
	w, h     int // h is the image height (half of the header's in an ICO)
	bpp      int
	palette  int // palette entries
	topDown  bool
	ico      bool
	size     int // header + palette + pixels (+ mask in an ICO)
	rowBytes int
}

func leInt32(b []byte) int {
	v := int(binary.LittleEndian.Uint32(b))
	if v >= 1<<31 {
		v -= 1 << 32
	}
	return v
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
	d := dib{ico: ico}
	if h < 0 && !ico { // top-down BMP
		h, d.topDown = -h, true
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
	if bpp <= 8 {
		d.palette = 1 << bpp
		if used != 0 {
			if used > d.palette {
				return dib{}, false
			}
			d.palette = used
		}
	} else if used != 0 {
		return dib{}, false
	}
	d.w, d.h, d.bpp = w, h, bpp
	d.rowBytes = (w*bpp + 31) / 32 * 4
	d.size = 40 + d.palette*4 + d.rowBytes*h
	if ico {
		d.size += (w + 31) / 32 * 4 * h
	}
	return d, true
}

// decode turns the validated image at the start of b into pixels.
func (d dib) decode(b []byte) (*image.NRGBA, bool) {
	if len(b) < d.size {
		return nil, false
	}
	pal := make([]color.NRGBA, d.palette)
	for i := range pal {
		e := b[40+4*i:]
		pal[i] = color.NRGBA{R: e[2], G: e[1], B: e[0], A: 255}
	}
	pix := b[40+d.palette*4:]
	mask := pix[d.rowBytes*d.h:]
	maskRow := (d.w + 31) / 32 * 4
	img := image.NewNRGBA(image.Rect(0, 0, d.w, d.h))
	anyAlpha := false
	for y := 0; y < d.h; y++ {
		sy := d.h - 1 - y // rows are stored bottom-up unless the height was negative
		if d.topDown {
			sy = y
		}
		row := pix[sy*d.rowBytes : (sy+1)*d.rowBytes]
		for x := 0; x < d.w; x++ {
			var c color.NRGBA
			switch d.bpp {
			case 1, 4, 8:
				per := 8 / d.bpp
				v := int(row[x/per]>>(8-d.bpp-(x%per)*d.bpp)) & (1<<d.bpp - 1)
				if v >= len(pal) {
					return nil, false
				}
				c = pal[v]
			case 16:
				v := int(binary.LittleEndian.Uint16(row[2*x:]))
				c = color.NRGBA{R: scale5(v >> 10), G: scale5(v >> 5), B: scale5(v), A: 255}
			case 24:
				c = color.NRGBA{R: row[3*x+2], G: row[3*x+1], B: row[3*x], A: 255}
			case 32:
				c = color.NRGBA{R: row[4*x+2], G: row[4*x+1], B: row[4*x], A: row[4*x+3]}
				anyAlpha = anyAlpha || c.A != 0
			}
			img.SetNRGBA(x, y, c)
		}
	}
	switch {
	case d.bpp == 32 && !anyAlpha:
		// A 32-bit bitmap without any alpha is opaque, or transparent where
		// the AND mask of an icon says so.
		for i := 3; i < len(img.Pix); i += 4 {
			img.Pix[i] = 255
		}
		if d.ico {
			applyMask(img, d, mask, maskRow)
		}
	case d.bpp != 32 && d.ico:
		applyMask(img, d, mask, maskRow)
	}
	return img, true
}

func scale5(v int) uint8 { v &= 31; return uint8((v<<3 | v>>2) & 0xff) }

// applyMask clears the alpha of the pixels the icon's AND mask marks.
func applyMask(img *image.NRGBA, d dib, mask []byte, rowLen int) {
	for y := 0; y < d.h; y++ {
		sy := d.h - 1 - y
		for x := 0; x < d.w; x++ {
			if mask[sy*rowLen+x/8]>>(7-x%8)&1 == 1 {
				img.Pix[img.PixOffset(x, y)+3] = 0
			}
		}
	}
}

// decodeBMP decodes a BMP file and returns it as PNG.
func decodeBMP(b []byte) []byte {
	if len(b) < 54 || b[0] != 'B' || b[1] != 'M' {
		return nil
	}
	d, ok := parseDIB(b[14:], false)
	if !ok || int(binary.LittleEndian.Uint32(b[10:])) != 14+40+d.palette*4 {
		return nil
	}
	img, ok := d.decode(b[14:])
	if !ok {
		return nil
	}
	return encodePNG(img)
}

var pngMagic = []byte("\x89PNG\r\n\x1a\n")

// decodeICO decodes the largest image of an icon file (a bitmap or an embedded
// PNG) and returns it as PNG. Entries that are not valid are skipped; a
// directory that points outside the file is refused.
func decodeICO(b []byte) []byte {
	if len(b) < 6 || binary.LittleEndian.Uint16(b[0:]) != 0 || binary.LittleEndian.Uint16(b[2:]) != 1 {
		return nil
	}
	n := int(binary.LittleEndian.Uint16(b[4:]))
	if n < 1 || n > maxICOImgs || len(b) < 6+16*n {
		return nil
	}
	var best []byte
	var bestD dib
	bestArea := 0
	for i := 0; i < n; i++ {
		e := b[6+16*i : 6+16*i+16]
		size := int(binary.LittleEndian.Uint32(e[8:]))
		off := int(binary.LittleEndian.Uint32(e[12:]))
		if size < 8 || off < 6+16*n || off > len(b) || size > len(b)-off {
			return nil
		}
		data := b[off : off+size]
		var d dib
		var w, h int
		if bytes.HasPrefix(data, pngMagic) {
			cfg, err := png.DecodeConfig(bytes.NewReader(data))
			if err != nil || !dimsOK(cfg.Width, cfg.Height) {
				continue
			}
			w, h = cfg.Width, cfg.Height
		} else {
			var ok bool
			if d, ok = parseDIB(data, true); !ok || len(data) < d.size {
				continue
			}
			w, h = d.w, d.h
		}
		if w*h > bestArea {
			best, bestD, bestArea = data, d, w*h
		}
	}
	if best == nil {
		return nil
	}
	if bytes.HasPrefix(best, pngMagic) {
		return reencodePNG(best)
	}
	img, ok := bestD.decode(best)
	if !ok {
		return nil
	}
	return encodePNG(img)
}
