package icons

import (
	"bytes"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"

	"golang.org/x/image/webp"
)

// Everything the server stores and serves as an icon passes sanitizeIcon. No
// byte of the remote file is relayed: every format is decoded to pixels and
// the pixels are encoded again by this server (PNG, JPEG and GIF with the
// standard library, ICO and BMP with the decoder in dib.go, WebP with
// golang.org/x/image/webp). ICO, BMP and WebP come out as PNG; of an ICO the
// largest image is kept. Metadata, comments, trailing bytes and unused
// container space therefore cannot survive, and a domain the caller controls
// cannot use this server as a relay for arbitrary data. A format that cannot
// be decoded (animated WebP, compressed BMP, SVG) is refused, never passed on.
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
		out, ct = decodeICO(b), "image/png"
	case "image/bmp":
		out, ct = decodeBMP(b), "image/png"
	case "image/webp":
		out, ct = decodeWebP(b), "image/png"
	default:
		return nil, "", false
	}
	if len(out) == 0 || len(out) > maxIconBytes {
		return nil, "", false
	}
	return out, ct, true
}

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

// decodeWebP decodes a still WebP (lossy, lossless, with or without alpha) and
// returns it as PNG. An animation has no VP8 or VP8L chunk at the top level,
// so the decoder refuses it.
func decodeWebP(b []byte) []byte {
	cfg, err := webp.DecodeConfig(bytes.NewReader(b))
	if err != nil || !dimsOK(cfg.Width, cfg.Height) {
		return nil
	}
	img, err := webp.Decode(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	return encodePNG(img)
}
