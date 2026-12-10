package crypto

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2Params are Argon2id parameters as encoded in a PHC string.
type Argon2Params struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
	Salt        []byte
	Hash        []byte
}

// Limits that bound the cost of verifying an attacker-influenced PHC string and
// reject parameters too weak to be meaningful.
const (
	argonMinMemory = 19 * 1024   // OWASP minimum, 19 MiB
	argonMaxMemory = 1024 * 1024 // 1 GiB
	argonMaxIter   = 20
	argonMinSalt   = 8
	argonMinHash   = 16
	argonMaxHash   = 128
)

// ErrInvalidPHC is returned for malformed or unsupported PHC strings.
var ErrInvalidPHC = errors.New("invalid argon2id PHC string")

// ParseArgon2idPHC parses "$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>" with
// unpadded standard base64, as produced by the argon2 CLI and libraries.
func ParseArgon2idPHC(phc string) (*Argon2Params, error) {
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return nil, ErrInvalidPHC
	}
	p := &Argon2Params{}
	seen := map[string]bool{}
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || seen[k] {
			return nil, ErrInvalidPHC
		}
		seen[k] = true
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return nil, ErrInvalidPHC
		}
		switch k {
		case "m":
			p.Memory = uint32(n)
		case "t":
			p.Iterations = uint32(n)
		case "p":
			if n == 0 || n > 255 {
				return nil, ErrInvalidPHC
			}
			p.Parallelism = uint8(n)
		default:
			return nil, ErrInvalidPHC
		}
	}
	if !seen["m"] || !seen["t"] || !seen["p"] {
		return nil, ErrInvalidPHC
	}
	dec := base64.RawStdEncoding.Strict()
	var err error
	if p.Salt, err = dec.DecodeString(parts[4]); err != nil {
		return nil, ErrInvalidPHC
	}
	if p.Hash, err = dec.DecodeString(parts[5]); err != nil {
		return nil, ErrInvalidPHC
	}
	if p.Memory < argonMinMemory || p.Memory > argonMaxMemory || p.Iterations < 1 || p.Iterations > argonMaxIter ||
		len(p.Salt) < argonMinSalt || len(p.Hash) < argonMinHash || len(p.Hash) > argonMaxHash {
		return nil, fmt.Errorf("%w: parameters out of accepted range", ErrInvalidPHC)
	}
	return p, nil
}

// VerifyArgon2idPHC checks password against an Argon2id PHC string in
// constant time.
func VerifyArgon2idPHC(phc, password string) (bool, error) {
	p, err := ParseArgon2idPHC(phc)
	if err != nil {
		return false, err
	}
	got := argon2.IDKey([]byte(password), p.Salt, p.Iterations, p.Memory, p.Parallelism, uint32(len(p.Hash))) //nolint:gosec // G115: ParseArgon2idPHC bounds len(p.Hash) to argonMaxHash
	return subtle.ConstantTimeCompare(got, p.Hash) == 1, nil
}

// HashArgon2idPHC hashes password into a PHC string with OWASP-recommended
// parameters (m=64 MiB, t=3, p=4). Used for tooling and tests.
func HashArgon2idPHC(password string) string {
	return HashArgon2idPHCWith(password, 64*1024, 3, 4)
}

// HashArgon2idPHCWith is HashArgon2idPHC with explicit parameters.
func HashArgon2idPHCWith(password string, memoryKiB, iterations uint32, parallelism uint8) string {
	salt := RandomBytes(16)
	h := argon2.IDKey([]byte(password), salt, iterations, memoryKiB, parallelism, 32)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", memoryKiB, iterations, parallelism,
		enc.EncodeToString(salt), enc.EncodeToString(h))
}
