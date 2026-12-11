package vault

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
)

// Every string leaf of a cipher is an encrypted string the client produced.
// bitwarden/server marks them [EncryptedString] and refuses anything else,
// so a client bug cannot store a secret in plain text and a key-like value
// cannot lose a piece. The tables below are the annotated properties of its
// request models (src/Api/Vault/Models/Cipher*Model.cs) with their
// [EncryptedStringLength] limits. The members that are not encrypted but
// typed there (dates, booleans, enums, integers) are bound to their type
// upstream, where a wrong value is a 400; the same tables list them. Unknown
// keys stay opaque, like upstream.

// encNode is the shape of one object: string leaves with their limit, typed
// leaves and nested arrays of objects. Keys are lower case; clients send
// camelCase, very old data PascalCase.
type encNode struct {
	leaves map[string]int
	lists  map[string]*encNode
	// typed are the members that are not encrypted but typed in upstream's
	// request models; a value of another type reaches every member's client.
	typed map[string]typedLeaf
}

type leafKind int

const (
	kindDate leafKind = iota + 1 // DateTime, DateTime?
	kindBool                     // bool?
	kindEnum                     // enum with values min..max, a number (old clients: a numeric string)
	kindInt                      // int?
)

type typedLeaf struct {
	kind     leafKind
	min, max int64
}

func typedLeaves(kind leafKind, min, max int64, names ...string) map[string]typedLeaf {
	m := make(map[string]typedLeaf, len(names))
	for _, n := range names {
		m[strings.ToLower(n)] = typedLeaf{kind, min, max}
	}
	return m
}

func joinTyped(ms ...map[string]typedLeaf) map[string]typedLeaf {
	out := map[string]typedLeaf{}
	for _, m := range ms {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

// valid reports whether raw is acceptable for the leaf; null always is (the
// members are nullable or optional, and responses render them as null).
func (l typedLeaf) valid(raw json.RawMessage) bool {
	if isNull(raw) {
		return true
	}
	switch l.kind {
	case kindDate:
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return false
		}
		_, ok := parseDate(s)
		return ok
	case kindBool:
		var b bool
		return json.Unmarshal(raw, &b) == nil
	case kindEnum:
		n, ok := intValue(raw, true)
		return ok && n >= l.min && n <= l.max
	case kindInt:
		n, ok := intValue(raw, false)
		return ok && n >= l.min && n <= l.max
	}
	return false
}

// intValue reads a JSON integer; with lenient also a decimal string.
func intValue(raw json.RawMessage, lenient bool) (int64, bool) {
	var num json.Number
	if err := json.Unmarshal(raw, &num); err == nil {
		n, err := strconv.ParseInt(string(num), 10, 64)
		return n, err == nil
	}
	if !lenient {
		return 0, false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// parseDate parses what .NET's DateTime binding takes from the clients:
// RFC 3339, the same without a zone, or a plain date.
func parseDate(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func leaves(limit int, names ...string) map[string]int {
	m := make(map[string]int, len(names))
	for _, n := range names {
		m[strings.ToLower(n)] = limit
	}
	return m
}

func join(ms ...map[string]int) map[string]int {
	out := map[string]int{}
	for _, m := range ms {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

var (
	fido2Node = &encNode{leaves: leaves(1000, "credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue",
		"rpId", "rpName", "userHandle", "userName", "userDisplayName", "counter", "discoverable"),
		typed: typedLeaves(kindDate, 0, 0, "creationDate")}
	// UriMatchType: Domain..Never.
	uriNode = &encNode{leaves: leaves(10000, "uri", "uriChecksum"), typed: typedLeaves(kindEnum, 0, 5, "match")}

	// typeNodes maps a cipher type to its type object.
	typeNodes = map[int]*encNode{
		typeLogin: {
			leaves: join(leaves(1000, "username", "totp"), leaves(5000, "password"), leaves(10000, "uri")),
			lists:  map[string]*encNode{"uris": uriNode, "fido2credentials": fido2Node},
			typed: joinTyped(typedLeaves(kindDate, 0, 0, "passwordRevisionDate"),
				typedLeaves(kindBool, 0, 0, "autofillOnPageLoad", "httpAuthenticationEnabled")),
		},
		// SecureNoteType has one value, Generic.
		typeSecureNote: {typed: typedLeaves(kindEnum, 0, 0, "type")},
		typeCard:       {leaves: leaves(1000, "cardholderName", "brand", "number", "expMonth", "expYear", "code")},
		typeIdentity: {leaves: leaves(1000, "title", "firstName", "middleName", "lastName", "address1", "address2",
			"address3", "city", "state", "postalCode", "country", "company", "email", "phone", "ssn", "username",
			"passportNumber", "licenseNumber")},
		typeSSHKey: {leaves: join(leaves(12000, "privateKey"), leaves(6000, "publicKey"), leaves(1000, "keyFingerprint"))},
		typeBankAccount: {leaves: leaves(1000, "bankName", "nameOnAccount", "accountType", "accountNumber",
			"routingNumber", "branchNumber", "pin", "swiftCode", "iban", "bankContactPhone")},
		typeDriversLicense: {leaves: leaves(1000, "firstName", "middleName", "lastName", "dateOfBirth", "licenseNumber",
			"issuingCountry", "issuingState", "issueDate", "issuingAuthority", "expirationDate", "licenseClass")},
		typePassport: {leaves: leaves(1000, "surname", "givenName", "dateOfBirth", "sex", "birthPlace", "nationality",
			"passportNumber", "passportType", "issuingCountry", "issuingAuthority", "issueDate", "expirationDate",
			"nationalIdentificationNumber")},
	}

	// FieldType: Text, Hidden, Boolean, Linked; LinkedId is an int?.
	fieldNode = &encNode{leaves: join(leaves(1000, "name"), leaves(5000, "value")),
		typed: joinTyped(typedLeaves(kindEnum, 0, 3, "type"), typedLeaves(kindInt, math.MinInt32, math.MaxInt32, "linkedId"))}
	historyNode = &encNode{leaves: leaves(5000, "password"), typed: typedLeaves(kindDate, 0, 0, "lastUsedDate")}
)

// encProblem names the first member of a cipher that failed its check.
type encProblem struct {
	path  string
	typed bool // a typed member, not an encrypted string
}

func (p *encProblem) message() string {
	field := strings.TrimPrefix(p.path, ".")
	if p.typed {
		return "The field " + field + " has an invalid value."
	}
	return "The field " + field + " is not a valid encrypted string."
}

// checkEnc validates the object raw against n and returns the first member
// that is not valid, or nil.
func checkEnc(raw json.RawMessage, n *encNode, path string) *encProblem {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return &encProblem{path: path}
	}
	// Every key is checked, not the first match: keys that differ only in
	// case collapse into one on output and must all be valid.
	for k, v := range m {
		key := strings.ToLower(k)
		if limit, ok := n.leaves[key]; ok {
			if isNull(v) {
				continue
			}
			var s string
			if json.Unmarshal(v, &s) != nil || !accounts.ValidEncString(s, limit) {
				return &encProblem{path: path + "." + k}
			}
			continue
		}
		if leaf, ok := n.typed[key]; ok {
			if !leaf.valid(v) {
				return &encProblem{path: path + "." + k, typed: true}
			}
			continue
		}
		if sub, ok := n.lists[key]; ok {
			if bad := checkEncList(v, sub, path+"."+k); bad != nil {
				return bad
			}
		}
	}
	return nil
}

// checkEncList validates every element of the array raw. A null array is
// fine; an element that is not an object is not.
func checkEncList(raw json.RawMessage, n *encNode, path string) *encProblem {
	if isNull(raw) {
		return nil
	}
	var arr []json.RawMessage
	if json.Unmarshal(raw, &arr) != nil {
		return &encProblem{path: path}
	}
	for _, e := range arr {
		if isNull(e) {
			continue
		}
		if bad := checkEnc(e, n, path); bad != nil {
			return bad
		}
	}
	return nil
}

// validateEncStrings checks the type object, custom fields and password
// history of a non-blob cipher: encrypted strings and typed members.
func (c *cipherRequest) validateEncStrings(td json.RawMessage) *validationError {
	if n := typeNodes[c.Type]; n != nil {
		if bad := checkEnc(td, n, ""); bad != nil {
			return &validationError{"Type", bad.message()}
		}
	}
	if bad := checkEncList(c.Fields, fieldNode, "Fields"); bad != nil {
		return &validationError{"Fields", bad.message()}
	}
	if bad := checkEncList(c.PasswordHistory, historyNode, "PasswordHistory"); bad != nil {
		return &validationError{"PasswordHistory", bad.message()}
	}
	return nil
}
