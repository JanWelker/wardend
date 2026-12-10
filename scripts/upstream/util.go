package main

import (
	"bytes"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// cleanText removes NUL and control characters (except \n and \t) and Unicode
// format characters (zero-width, bidi overrides, BOM) from untrusted text and
// normalises line endings.
func cleanText(s string) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == ' ', r == ' ':
			return -1
		}
		return r
	}, s)
}

// truncateBytes cuts s to at most max bytes at a line boundary when possible,
// never in the middle of a UTF-8 sequence. It reports whether it cut.
func truncateBytes(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	cut := s[:max]
	if i := strings.LastIndexByte(cut, '\n'); i > max/2 {
		cut = cut[:i]
	}
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut, true
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(cleanText(s)), " ")
	s, _ = truncateBytes(s, max)
	return s
}
