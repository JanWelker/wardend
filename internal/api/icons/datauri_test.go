package icons

import (
	"bytes"
	"testing"
)

// data: URIs in a fetched page are untrusted input: both encodings decode,
// and anything malformed is refused instead of yielding partial bytes.
func TestDecodeDataURI(t *testing.T) {
	for _, tc := range []struct {
		name string
		uri  string
		want []byte
		ok   bool
	}{
		{"base64", "data:image/png;base64,aGVsbG8=", []byte("hello"), true},
		{"base64 unpadded", "data:image/png;base64,aGVsbG8", []byte("hello"), true},
		{"base64 with whitespace", "data:image/png;base64,aGVs\n bG8=\t", []byte("hello"), true},
		{"base64 flag with spaces and case", "data:image/png ; BASE64,aGVsbG8=", []byte("hello"), true},
		{"percent encoded", "data:image/svg+xml,%3Csvg%3E", []byte("<svg>"), true},
		{"plain", "data:,abc", []byte("abc"), true},
		{"empty payload", "data:image/png;base64,", []byte{}, true},
		{"no comma", "data:image/png;base64", nil, false},
		{"bad base64", "data:image/png;base64,@@@@", nil, false},
		{"bad percent escape", "data:image/png,%zz", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := decodeDataURI(tc.uri)
			if ok != tc.ok || (ok && !bytes.Equal(got, tc.want)) {
				t.Fatalf("decodeDataURI(%q) = %q, %v; want %q, %v", tc.uri, got, ok, tc.want, tc.ok)
			}
		})
	}
}

func FuzzDecodeDataURI(f *testing.F) {
	for _, s := range []string{"data:,", "data:image/png;base64,aGVsbG8=", "data:x;base64,%%", "data:;base64;base64,AA"} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, s string) {
		// The caller guarantees the "data:" prefix; the decoder must not panic.
		decodeDataURI("data:" + s)
	})
}
