package vault

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
)

// Hide-passwords editors ("can edit, except passwords").
//
// A member whose best assignment to an organization cipher has
// hide_passwords set is told viewPassword=false. Neither this server nor
// bitwarden/server redacts anything in responses for such a member (the
// values are encrypted with the organization key the member holds anyway);
// the official clients hide them: the login password (no reveal or copy) and
// the values of hidden custom fields are gated on viewPassword, the TOTP seed
// is never shown (only the current code) and passkeys only show their
// creation date. Card security codes and SSH private keys are NOT gated on
// viewPassword in the clients, so they are not protected here either: a
// member who may see a value may also edit it.
//
// What the server must make sure is that such a member cannot *replace* the
// protected values: otherwise they could plant a password or TOTP seed of
// their choosing that everyone else in the collection then uses. keepHidden
// therefore copies the login password, TOTP, passkeys, hidden custom fields
// (any item type) and the password history (old passwords) of the stored
// cipher over whatever the request carried, on every update of an existing
// organization cipher. The request is not refused, because clients send back
// the values they received (or placeholders). bitwarden/server keeps the
// password, TOTP and passkeys (PM-17733, CipherService
// ValidateViewPasswordUserAsync, 2025).
//
// Three changes cannot be merged that way and are refused instead:
//   - a different cipher key: the content would be re-encrypted under a key
//     the preserved values are not encrypted with (upstream refuses adding
//     a key for the same reason);
//   - a different type: changing a login into a note and back would drop
//     the password and then accept a new one;
//   - a v2 sealed cipher blob: the server cannot see the fields inside it.

var (
	errHiddenKey  = httpx.BadRequest("You do not have permission to change the encryption key of this item.")
	errHiddenType = httpx.BadRequest("You do not have permission to change the type of this item.")
	errHiddenBlob = httpx.BadRequest("You do not have permission to edit this item.")
)

// hiddenLoginKeys are the login properties hidden from hide-passwords members.
var hiddenLoginKeys = []string{"password", "totp", "fido2Credentials"}

// keepHidden restores the parts of stored that are hidden from the caller
// into updated, the same cipher after the request was applied.
func keepHidden(stored, updated *model.Cipher) error {
	if !sameKey(stored.Key, updated.Key) {
		return errHiddenKey
	}
	if stored.Type != updated.Type {
		return errHiddenType
	}
	if isBlob(stored.Data) || isBlob(updated.Data) {
		if stored.Data != updated.Data {
			return errHiddenBlob
		}
		return nil
	}
	if updated.Type == typeLogin {
		data, err := mergeLogin(stored.Data, updated.Data)
		if err != nil {
			return err
		}
		updated.Data = data
	}
	fields, err := mergeHiddenFields(stored.Fields, updated.Fields)
	if err != nil {
		return err
	}
	updated.Fields = fields
	updated.PasswordHistory = stored.PasswordHistory
	return nil
}

func sameKey(a, b *string) bool {
	norm := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	return norm(a) == norm(b)
}

// mergeLogin returns the login data of updated with the hidden properties
// (whatever their spelling) taken from stored, absent ones included.
func mergeLogin(stored, updated string) (string, error) {
	newM, err := objectOf(updated)
	if err != nil {
		return "", httpx.BadRequest("Invalid cipher data.").WithErr(err)
	}
	// Stored data that does not parse has nothing to preserve.
	oldM, _ := objectOf(stored)
	for k := range newM {
		if isHiddenLoginKey(k) {
			delete(newM, k)
		}
	}
	for k, v := range oldM {
		if isHiddenLoginKey(k) {
			newM[k] = v
		}
	}
	out, err := encodeAny(newM)
	if err != nil {
		return "", httpx.Internal(err)
	}
	return out, nil
}

func isHiddenLoginKey(k string) bool {
	for _, h := range hiddenLoginKeys {
		if strings.EqualFold(k, h) {
			return true
		}
	}
	return false
}

func objectOf(s string) (map[string]any, error) {
	v, err := decodeAny([]byte(s))
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return map[string]any{}, nil
	}
	return m, nil
}

// hiddenField reports whether clients show the custom field as hidden: type
// 1, or a type fieldsJSON turns into 1 (missing or not a number).
func hiddenField(f any) bool {
	m, ok := f.(map[string]any)
	if !ok {
		return false
	}
	t, ok := lookupCI(m, "type")
	if !ok {
		return true
	}
	switch x := t.(type) {
	case json.Number:
		return x.String() == "1"
	case string:
		n, err := strconv.ParseUint(x, 10, 8)
		return err != nil || n == 1
	}
	return true
}

// mergeHiddenFields drops the hidden custom fields of the request and puts
// the stored hidden fields back at their stored positions; the visible
// fields keep the order the request gave them.
func mergeHiddenFields(stored, updated *string) (*string, error) {
	oldList, err := fieldList(stored)
	if err != nil {
		oldList = nil // stored garbage: nothing to preserve
	}
	newList, err := fieldList(updated)
	if err != nil {
		return nil, httpx.BadRequest("Invalid fields.").WithErr(err)
	}
	var visible []any
	changed := false
	for _, f := range newList {
		if hiddenField(f) {
			changed = true
			continue
		}
		visible = append(visible, f)
	}
	// Grown by append: no capacity arithmetic on request-derived lengths.
	var out []any
	j := 0
	for i, f := range oldList {
		if !hiddenField(f) {
			continue
		}
		changed = true
		for len(out) < i && j < len(visible) {
			out = append(out, visible[j])
			j++
		}
		out = append(out, f)
	}
	out = append(out, visible[j:]...)
	if !changed {
		return updated, nil
	}
	if len(out) == 0 && stored == nil {
		return nil, nil
	}
	if out == nil {
		out = []any{} // "[]", not "null"
	}
	s, err := encodeAny(out)
	if err != nil {
		return nil, httpx.Internal(err)
	}
	return &s, nil
}

func fieldList(s *string) ([]any, error) {
	if s == nil {
		return nil, nil
	}
	v, err := decodeAny([]byte(*s))
	if err != nil {
		return nil, err
	}
	arr, _ := v.([]any)
	return arr, nil
}
