package icons

import (
	"errors"
	"strings"

	"golang.org/x/net/idna"
)

// maxDomainLen keeps "<domain>.png.miss" within the storage name limit (200).
const maxDomainLen = 190

var errInvalidDomain = errors.New("invalid domain")

// reservedTLDs are never public names; refusing them early saves a lookup and
// keeps split-horizon DNS names out of the fetcher. The dial-time address
// check remains the real protection.
var reservedTLDs = map[string]bool{
	"localhost": true, "local": true, "internal": true, "lan": true, "intranet": true,
	"corp": true, "home": true, "arpa": true, "invalid": true, "onion": true,
}

// ValidateDomain returns the canonical (lowercase, punycode) form of a host
// name suitable for icon lookup, or an error. It is deliberately stricter than
// DNS: letters, digits and hyphens in labels only, at least one dot, no IP
// literal in any notation, no port, userinfo, path, trailing dot or
// whitespace, TLD starting with a letter (which excludes 127.1, 0x7f.1 and
// decimal/octal/hex integer forms).
func ValidateDomain(s string) (string, error) {
	if s == "" || len(s) > 4*maxDomainLen {
		return "", errInvalidDomain
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f { // controls, space
			return "", errInvalidDomain
		}
		if c >= 0x80 {
			a, err := idna.Lookup.ToASCII(s)
			if err != nil {
				return "", errInvalidDomain
			}
			s = a
			break
		}
	}
	s = strings.ToLower(s)
	if len(s) > maxDomainLen {
		return "", errInvalidDomain
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' {
			return "", errInvalidDomain
		}
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", errInvalidDomain
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", errInvalidDomain
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 || tld[0] < 'a' || tld[0] > 'z' || reservedTLDs[tld] {
		return "", errInvalidDomain
	}
	return s, nil
}
