package crypto

import "strings"

// Encrypted strings ("EncString") are the format official clients use for
// every value the server must not read: "<type>.<piece>|<piece>|...", each
// piece base64. The server never decrypts them, but it refuses values that
// cannot be one: plain text a buggy client forgot to encrypt, and key
// material with a piece missing (a type 2 key without its MAC is the
// downgrade shape of the "malicious server" papers).
//
// ValidEncString is a port of bitwarden/server's EncryptedStringAttribute
// (src/Core/Utilities/EncryptedStringAttribute.cs): the same accepted types,
// piece counts, fixed piece sizes and permissive base64. Type 0 (AES-CBC
// without MAC) is still accepted because upstream still accepts it.
//
// Deliberate differences from upstream: the header must be decimal digits
// (upstream additionally accepts enum names such as "AesCbc256_B64", and
// surrounding whitespace or a sign through byte.TryParse); no client sends
// those, and a stored value that clients cannot parse is no use to anyone.

const (
	encIVBytes  = 16
	encMACBytes = 32
	encAny      = -1 // the piece has no fixed decoded length
)

// encPieces lists the decoded byte length expected for every piece of a
// type; its length is the required piece count.
var encPieces = map[int][]int{
	0: {encIVBytes, encAny},              // AesCbc256_B64: iv|ct
	2: {encIVBytes, encAny, encMACBytes}, // AesCbc256_HmacSha256_B64: iv|ct|mac
	3: {encAny},                          // Rsa2048_OaepSha256_B64
	4: {encAny},                          // Rsa2048_OaepSha1_B64
	5: {encAny, encAny},                  // Rsa2048_OaepSha256_HmacSha256_B64: ct|mac
	6: {encAny, encAny},                  // Rsa2048_OaepSha1_HmacSha256_B64: ct|mac
	7: {encAny},                          // CoseEncrypt0B64
}

// ValidEncString reports whether s is a well-formed encrypted string. The
// empty string is not (upstream refuses it as well; clients send null).
func ValidEncString(s string) bool {
	head, rest, hasHead := strings.Cut(s, ".")
	if !hasHead {
		// Header-less legacy form: iv|ct|mac with two separators, else iv|ct.
		if strings.Count(s, "|") == 2 {
			return validPieces(s, encPieces[2])
		}
		return validPieces(s, encPieces[0])
	}
	t, ok := encType(head)
	if !ok {
		return false
	}
	want, ok := encPieces[t]
	if !ok {
		return false
	}
	return validPieces(rest, want)
}

// encType parses the type header: one to three decimal digits, at most 255.
func encType(h string) (int, bool) {
	if h == "" || len(h) > 3 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n <= 255
}

func validPieces(s string, want []int) bool {
	for i, size := range want {
		piece := s
		if i < len(want)-1 {
			var ok bool
			if piece, s, ok = strings.Cut(s, "|"); !ok {
				return false
			}
		} else if strings.IndexByte(s, '|') >= 0 {
			return false // an extra piece
		}
		if n, ok := b64Len(piece); !ok || (size != encAny && n != size) {
			return false
		}
	}
	return true
}

// b64Len validates a padded standard-alphabet base64 piece and returns its
// decoded length. Like upstream it ignores whether the unused bits of the
// last character are zero (some clients write them non-canonically).
func b64Len(p string) (int, bool) {
	if p == "" || len(p)%4 != 0 {
		return 0, false
	}
	data := strings.TrimRight(p, "=")
	pad := len(p) - len(data)
	if pad > 2 {
		return 0, false
	}
	if data == "" {
		return 0, false
	}
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
			return 0, false
		}
	}
	return len(p)/4*3 - pad, true
}
