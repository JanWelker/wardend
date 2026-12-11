package vault

import (
	"encoding/json"
	"strings"

	"github.com/JanWelker/wardend/internal/api/accounts"
)

// Every leaf of a cipher is an encrypted string the client produced.
// bitwarden/server marks them [EncryptedString] and refuses anything else,
// so a client bug cannot store a secret in plain text and a key-like value
// cannot lose a piece. The tables below are the annotated properties of its
// request models (src/Api/Vault/Models/Cipher*Model.cs) with their
// [EncryptedStringLength] limits. Unknown keys stay opaque, like upstream.

// encNode is the shape of one object: string leaves with their limit and
// nested arrays of objects. Keys are lower case; clients send camelCase, very
// old data PascalCase.
type encNode struct {
	leaves map[string]int
	lists  map[string]*encNode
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
		"rpId", "rpName", "userHandle", "userName", "userDisplayName", "counter", "discoverable")}
	uriNode = &encNode{leaves: leaves(10000, "uri", "uriChecksum")}

	// typeNodes maps a cipher type to its type object.
	typeNodes = map[int]*encNode{
		typeLogin: {
			leaves: join(leaves(1000, "username", "totp"), leaves(5000, "password"), leaves(10000, "uri")),
			lists:  map[string]*encNode{"uris": uriNode, "fido2credentials": fido2Node},
		},
		typeSecureNote: {},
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

	fieldNode   = &encNode{leaves: join(leaves(1000, "name"), leaves(5000, "value"))}
	historyNode = &encNode{leaves: leaves(5000, "password")}
)

// checkEnc validates the object raw against n and returns the dotted path of
// the first leaf that is not a valid encrypted string, or "".
func checkEnc(raw json.RawMessage, n *encNode, path string) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return path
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
				return path + "." + k
			}
			continue
		}
		if sub, ok := n.lists[key]; ok {
			if bad := checkEncList(v, sub, path+"."+k); bad != "" {
				return bad
			}
		}
	}
	return ""
}

// checkEncList validates every element of the array raw. A null array is
// fine; elements that are not objects are left to the clients.
func checkEncList(raw json.RawMessage, n *encNode, path string) string {
	if isNull(raw) {
		return ""
	}
	var arr []json.RawMessage
	if json.Unmarshal(raw, &arr) != nil {
		return path
	}
	for _, e := range arr {
		if isNull(e) {
			continue
		}
		if bad := checkEnc(e, n, path); bad != "" {
			return bad
		}
	}
	return ""
}

// validateEncStrings checks the type object, custom fields and password
// history of a non-blob cipher.
func (c *cipherRequest) validateEncStrings(td json.RawMessage) *validationError {
	if n := typeNodes[c.Type]; n != nil {
		if bad := checkEnc(td, n, ""); bad != "" {
			return &validationError{"Type", "The field " + strings.TrimPrefix(bad, ".") + " is not a valid encrypted string."}
		}
	}
	if bad := checkEncList(c.Fields, fieldNode, "Fields"); bad != "" {
		return &validationError{"Fields", "The field " + bad + " is not a valid encrypted string."}
	}
	if bad := checkEncList(c.PasswordHistory, historyNode, "PasswordHistory"); bad != "" {
		return &validationError{"PasswordHistory", "The field " + bad + " is not a valid encrypted string."}
	}
	return nil
}
