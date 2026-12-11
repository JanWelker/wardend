package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
)

// leakPatterns returns the byte strings whose presence in an output means the
// secret leaked: the raw value, its hex encoding (both cases) and its base64
// encodings (standard and URL alphabet) at each of the three byte alignments
// it can have inside a longer encoded stream. For an alignment the encoded
// characters that also depend on neighbouring bytes are cut off.
func leakPatterns(secret string) map[string][]byte {
	s := []byte(secret)
	p := map[string][]byte{
		"raw":       s,
		"hex":       []byte(hex.EncodeToString(s)),
		"hex-upper": bytes.ToUpper([]byte(hex.EncodeToString(s))),
	}
	for name, enc := range map[string]*base64.Encoding{"base64": base64.StdEncoding, "base64url": base64.URLEncoding} {
		for shift := 0; shift < 3; shift++ {
			buf := append(make([]byte, shift), s...)
			e := enc.EncodeToString(buf)
			// Characters before index ceil(shift*4/3) mix in the prefix bytes.
			start := (shift*4 + 2) / 3
			// The last group mixes in following bytes (or padding) unless the
			// length is a multiple of three.
			end := (len(buf) / 3) * 4
			if end-start < 8 {
				continue // secret too short to have a stable core at this alignment
			}
			p[fmt.Sprintf("%s-shift%d", name, shift)] = []byte(e[start:end])
		}
	}
	return p
}

// LeakFinding names the file and the encoding, never the secret.
type LeakFinding struct {
	File, Secret, Form string
}

// ScanLeaks looks for every non-empty secret (name -> value) in files, in the
// forms produced by leakPatterns. Secrets shorter than 16 bytes are refused:
// matching them would be noise, and real model keys are much longer.
func ScanLeaks(secrets map[string]string, files []string) ([]LeakFinding, error) {
	type pat struct {
		secret, form string
		b            []byte
	}
	var pats []pat
	for name, v := range secrets {
		if v == "" {
			continue
		}
		if len(v) < 16 {
			return nil, fmt.Errorf("secret %s is shorter than 16 bytes; refusing to scan for it", name)
		}
		for form, b := range leakPatterns(v) {
			pats = append(pats, pat{name, form, b})
		}
	}
	var found []LeakFinding
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: operator-supplied paths
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, p := range pats {
			if bytes.Contains(b, p.b) {
				found = append(found, LeakFinding{File: f, Secret: p.secret, Form: p.form})
			}
		}
	}
	return found, nil
}
