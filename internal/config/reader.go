package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// LookupFunc returns the value of an environment variable and whether it was set.
// os.LookupEnv satisfies it; tests pass a map-backed function.
type LookupFunc func(key string) (string, bool)

// MapLookup returns a LookupFunc over a fixed map, for tests.
func MapLookup(m map[string]string) LookupFunc {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

// Reader parses typed values from a LookupFunc and collects every error, so a
// misconfiguration is reported in one go and startup fails closed.
//
// Feature modules that need their own settings use a Reader over
// Config.Lookup in their Register function and return Reader.Err().
type Reader struct {
	lookup LookupFunc
	errs   []error
}

// NewReader returns a Reader over lookup.
func NewReader(lookup LookupFunc) *Reader {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	return &Reader{lookup: lookup}
}

// Err returns all collected errors joined, or nil.
func (r *Reader) Err() error { return errors.Join(r.errs...) }

// Fail records an error for key.
func (r *Reader) Fail(key, format string, args ...any) {
	r.errs = append(r.errs, fmt.Errorf("%s: %s", key, fmt.Sprintf(format, args...)))
}

// raw returns the trimmed value of key. An empty value counts as unset.
func (r *Reader) raw(key string) (string, bool) {
	v, ok := r.lookup(key)
	if !ok {
		return "", false
	}
	v = strings.TrimSpace(v)
	return v, v != ""
}

// String returns the value of key or def.
func (r *Reader) String(key, def string) string {
	if v, ok := r.raw(key); ok {
		return v
	}
	return def
}

// Secret returns the value of key, or the contents of the file named by
// key_FILE. Setting both is an error. Trailing newlines of the file are dropped.
func (r *Reader) Secret(key string) string {
	v, okV := r.raw(key)
	path, okF := r.raw(key + "_FILE")
	switch {
	case okV && okF:
		r.Fail(key, "set either %s or %s_FILE, not both", key, key)
		return ""
	case okF:
		b, err := os.ReadFile(path) //nolint:gosec // G304: *_FILE secrets are operator-supplied paths by design
		if err != nil {
			r.Fail(key+"_FILE", "cannot read secret file: %v", err)
			return ""
		}
		return strings.TrimRight(string(b), "\r\n")
	default:
		return v
	}
}

// Bool returns the boolean value of key or def. Only true/false/1/0 are accepted.
func (r *Reader) Bool(key string, def bool) bool {
	v, ok := r.raw(key)
	if !ok {
		return def
	}
	switch strings.ToLower(v) {
	case "true", "1":
		return true
	case "false", "0":
		return false
	}
	r.Fail(key, "invalid boolean %q", v)
	return def
}

// Int returns the integer value of key or def and checks it lies in [lo, hi].
func (r *Reader) Int(key string, def, lo, hi int) int {
	v, ok := r.raw(key)
	if !ok {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		r.Fail(key, "invalid integer %q", v)
		return def
	}
	if n < lo || n > hi {
		r.Fail(key, "must be between %d and %d, got %d", lo, hi, n)
		return def
	}
	return n
}

// Int64 is Int for int64 values, such as byte sizes.
func (r *Reader) Int64(key string, def, lo, hi int64) int64 {
	v, ok := r.raw(key)
	if !ok {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		r.Fail(key, "invalid integer %q", v)
		return def
	}
	if n < lo || n > hi {
		r.Fail(key, "must be between %d and %d, got %d", lo, hi, n)
		return def
	}
	return n
}

// Duration returns a Go duration (e.g. "90s", "2h") or def, bounded by [lo, hi].
func (r *Reader) Duration(key string, def, lo, hi time.Duration) time.Duration {
	v, ok := r.raw(key)
	if !ok {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		r.Fail(key, "invalid duration %q", v)
		return def
	}
	if d < lo || d > hi {
		r.Fail(key, "must be between %s and %s, got %s", lo, hi, d)
		return def
	}
	return d
}

// List returns a comma-separated list with empty entries removed.
func (r *Reader) List(key string) []string {
	v, ok := r.raw(key)
	if !ok {
		return nil
	}
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Enum returns the value of key, which must be one of allowed, or def.
func (r *Reader) Enum(key, def string, allowed ...string) string {
	v, ok := r.raw(key)
	if !ok {
		return def
	}
	v = strings.ToLower(v)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	r.Fail(key, "must be one of %s, got %q", strings.Join(allowed, ", "), v)
	return def
}

// Prefixes parses a comma-separated list of CIDRs or single IPs.
func (r *Reader) Prefixes(key string) []netip.Prefix {
	var out []netip.Prefix
	for _, e := range r.List(key) {
		if strings.Contains(e, "/") {
			p, err := netip.ParsePrefix(e)
			if err != nil {
				r.Fail(key, "invalid CIDR %q", e)
				continue
			}
			// Peer addresses are unmapped before matching, so an
			// IPv4-mapped range (::ffff:10.0.0.0/104) would never match;
			// translate it to the IPv4 range it means.
			if p.Addr().Is4In6() {
				if p.Bits() < 96 {
					r.Fail(key, "IPv4-mapped CIDR %q is wider than the IPv4 space", e)
					continue
				}
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(e)
		if err != nil {
			r.Fail(key, "invalid IP %q", e)
			continue
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}
