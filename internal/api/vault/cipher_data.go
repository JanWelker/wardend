package vault

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Ciphers are stored the way vaultwarden stores them: the encrypted name,
// notes, fields and password history in their own columns and the
// type-specific object (login, card, identity, ...) as JSON in data. The
// server never sees a plain value: every leaf is an EncString the client
// produced, and the structure is kept opaque apart from the fixups that
// keep clients from crashing on old data.

// Cipher types.
const (
	typeLogin          = 1
	typeSecureNote     = 2
	typeCard           = 3
	typeIdentity       = 4
	typeSSHKey         = 5
	typeBankAccount    = 6
	typeDriversLicense = 7
	typePassport       = 8
)

var typeKeys = map[int]string{
	typeLogin: "login", typeSecureNote: "secureNote", typeCard: "card", typeIdentity: "identity",
	typeSSHKey: "sshKey", typeBankAccount: "bankAccount", typeDriversLicense: "driversLicense", typePassport: "passport",
}

// Limits on client-supplied cipher content (upstream model validation).
const (
	maxNameLen        = 10_000  // encrypted name; upstream [EncryptedStringLength(1000)] on the plaintext side
	maxNotesLen       = 10_000  // upstream's (vaultwarden's) encrypted note limit
	maxKeyLen         = 10_000  // wrapped cipher key
	maxDataLen        = 500_000 // upstream [StringLength(500000)] on Data
	maxFieldsLen      = 500_000
	maxHistoryLen     = 500_000
	maxFolderNameLen  = 10_000
	maxAttachmentName = 10_000
)

// cipherRequest is upstream's CipherRequestModel.
type cipherRequest struct {
	ID               *string `json:"id"`
	FolderID         *string `json:"folderId"`
	OrganizationID   *string `json:"organizationId"`
	Key              *string `json:"key"`
	EncryptedFor     *string `json:"encryptedFor"`
	EncryptedByKeyID *string `json:"encryptedByKeyId"`
	Type             int     `json:"type"`
	Name             *string `json:"name"`
	Notes            *string `json:"notes"`
	Fields           json.RawMessage
	Login            json.RawMessage `json:"login"`
	SecureNote       json.RawMessage `json:"secureNote"`
	Card             json.RawMessage `json:"card"`
	Identity         json.RawMessage `json:"identity"`
	SSHKey           json.RawMessage `json:"sshKey"`
	BankAccount      json.RawMessage `json:"bankAccount"`
	DriversLicense   json.RawMessage `json:"driversLicense"`
	Passport         json.RawMessage `json:"passport"`
	// Data is the sealed blob of a v2 cipher, replacing all fields above.
	Data            *string         `json:"data"`
	Favorite        *bool           `json:"favorite"`
	Reprompt        *int            `json:"reprompt"`
	PasswordHistory json.RawMessage `json:"passwordHistory"`
	// Attachments2 re-keys attachments during key rotation and sharing.
	Attachments2          map[string]attachmentRename `json:"attachments2"`
	LastKnownRevisionDate *string                     `json:"lastKnownRevisionDate"`
	ArchivedDate          *string                     `json:"archivedDate"`
}

type attachmentRename struct {
	FileName string `json:"fileName"`
	Key      string `json:"key"`
}

// normalize trims optional ids: clients send "" for "none".
func (c *cipherRequest) normalize() {
	for _, p := range []**string{&c.FolderID, &c.OrganizationID, &c.ID} {
		if *p != nil && strings.TrimSpace(**p) == "" {
			*p = nil
		}
	}
}

func isNull(r json.RawMessage) bool {
	t := bytes.TrimSpace(r)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}

func (c *cipherRequest) typeData() (json.RawMessage, bool) {
	var r json.RawMessage
	switch c.Type {
	case typeLogin:
		r = c.Login
	case typeSecureNote:
		r = c.SecureNote
	case typeCard:
		r = c.Card
	case typeIdentity:
		r = c.Identity
	case typeSSHKey:
		r = c.SSHKey
	case typeBankAccount:
		r = c.BankAccount
	case typeDriversLicense:
		r = c.DriversLicense
	case typePassport:
		r = c.Passport
	default:
		return nil, false
	}
	return r, true
}

// isBlob reports whether data is a v2 cipher blob, recognized like upstream
// by a top-level "format_version" key.
func isBlob(data string) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(data), &m) != nil {
		return false
	}
	_, ok := m["format_version"]
	return ok
}

// validationError is a field-level model error.
type validationError struct {
	Field, Message string
}

// validate runs upstream's model checks. It returns the first problem.
func (c *cipherRequest) validate() *validationError {
	blob := c.Data != nil && isBlob(*c.Data)
	if c.Data != nil && len(*c.Data) > maxDataLen {
		return &validationError{"Data", fmt.Sprintf("The field Data must be a string with a maximum length of %d.", maxDataLen)}
	}
	if !blob {
		if c.Name == nil || strings.TrimSpace(*c.Name) == "" {
			return &validationError{"Name", "The Name field is required."}
		}
	}
	if c.Name != nil && len(*c.Name) > maxNameLen {
		return &validationError{"Name", "The field Name exceeds the maximum encrypted value length."}
	}
	// bitwarden/server marks these [EncryptedString]; vaultwarden accepts
	// any text. Rejecting plain text catches clients that would store a
	// secret unencrypted. The cipher key is not annotated upstream, but it
	// is wrapped key material, so it gets the same check here.
	if c.Name != nil && !blob && !accounts.ValidEncString(*c.Name, maxNameLen) {
		return &validationError{"Name", "The field Name is not a valid encrypted string."}
	}
	if c.Notes != nil && *c.Notes != "" && !accounts.ValidEncString(*c.Notes, maxNotesLen) {
		return &validationError{"Notes", "The field Notes is not a valid encrypted string."}
	}
	if c.Key != nil && *c.Key != "" && !accounts.ValidEncString(*c.Key, maxKeyLen) {
		return &validationError{"Key", "The field Key is not a valid encrypted string."}
	}
	if c.Notes != nil && len(*c.Notes) > maxNotesLen {
		return &validationError{"Notes", fmt.Sprintf("The field Notes exceeds the maximum encrypted value length of %d characters.", maxNotesLen)}
	}
	if c.Key != nil && len(*c.Key) > maxKeyLen {
		return &validationError{"Key", "The field Key exceeds the maximum encrypted value length."}
	}
	td, ok := c.typeData()
	if !ok {
		return &validationError{"Type", "Invalid type"}
	}
	if !blob {
		if isNull(td) {
			return &validationError{"Type", "Data missing"}
		}
		if len(td) > maxDataLen {
			return &validationError{"Type", "The cipher data is too large."}
		}
		if !jsonIs(td, '{') {
			return &validationError{"Type", "Invalid cipher data."}
		}
	}
	if !blob {
		if v := c.validateEncStrings(td); v != nil {
			return v
		}
	}
	if !isNull(c.Fields) && (len(c.Fields) > maxFieldsLen || !jsonIs(c.Fields, '[')) {
		return &validationError{"Fields", "Invalid fields."}
	}
	if !isNull(c.PasswordHistory) {
		if len(c.PasswordHistory) > maxHistoryLen || !jsonIs(c.PasswordHistory, '[') {
			return &validationError{"PasswordHistory", "Invalid password history."}
		}
		var ph []map[string]any
		if json.Unmarshal(c.PasswordHistory, &ph) == nil {
			for _, e := range ph {
				if p, ok := lookupCI(e, "password"); ok {
					if _, isStr := p.(string); !isStr {
						return &validationError{"PasswordHistory", "The password history contains a `null` value. Only strings are allowed."}
					}
				}
			}
		}
	}
	for id, a := range c.Attachments2 {
		if len(id) > 200 || len(a.FileName) > maxAttachmentName || len(a.Key) > maxKeyLen {
			return &validationError{"Attachments2", "Invalid attachment data."}
		}
		// Re-keying (rotation, sharing) writes both; what is given must be an
		// encrypted string. An empty value is accepted for compatibility with
		// attachments that never had a key.
		if (a.FileName != "" && !accounts.ValidEncString(a.FileName, maxAttachmentName)) ||
			(a.Key != "" && !accounts.ValidEncString(a.Key, maxKeyLen)) {
			return &validationError{"Attachments2", "The attachment file name or key is not a valid encrypted string."}
		}
	}
	return nil
}

func (v *validationError) httpError() error { return httpx.BadRequest(v.Message) }

func jsonIs(r json.RawMessage, open byte) bool {
	t := bytes.TrimSpace(r)
	return len(t) > 0 && t[0] == open && json.Valid(t)
}

// lookupCI finds key in m case-insensitively on the first letter (clients
// send camelCase, very old data has PascalCase).
func lookupCI(m map[string]any, key string) (any, bool) {
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

func decodeAny(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func encodeAny(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// dropResponse removes the "response" key clients sometimes leave in
// objects (a by-product of their JavaScript models).
func dropResponse(v any) {
	if m, ok := v.(map[string]any); ok {
		for k := range m {
			if strings.EqualFold(k, "response") {
				delete(m, k)
			}
		}
	}
}

// apply sets the content of c from a validated request (upstream
// set_cipher_content). Organization, owner, folder and favorite are set by
// the caller.
func (c *cipherRequest) apply(dst *model.Cipher) error {
	dst.Type = c.Type
	if c.Data != nil && isBlob(*c.Data) {
		// A blob holds everything, the name included; the column is NOT NULL.
		dst.Name, dst.Notes, dst.Fields, dst.PasswordHistory = "", nil, nil, nil
		dst.Data = *c.Data
	} else {
		td, _ := c.typeData()
		v, err := decodeAny(td)
		if err != nil {
			return httpx.BadRequest("Invalid cipher data.").WithErr(err)
		}
		dropResponse(v)
		if m, ok := v.(map[string]any); ok {
			if uris, ok := lookupCI(m, "uris"); ok {
				if arr, ok := uris.([]any); ok {
					for _, u := range arr {
						dropResponse(u)
					}
				}
			}
		}
		if dst.Data, err = encodeAny(v); err != nil {
			return httpx.Internal(err)
		}
		dst.Name = *c.Name
		dst.Notes = c.Notes
		dst.Fields = nil
		if !isNull(c.Fields) {
			f, err := decodeAny(c.Fields)
			if err != nil {
				return httpx.BadRequest("Invalid fields.").WithErr(err)
			}
			if arr, ok := f.([]any); ok {
				for _, x := range arr {
					dropResponse(x)
				}
			}
			s, err := encodeAny(f)
			if err != nil {
				return httpx.Internal(err)
			}
			dst.Fields = &s
		}
		dst.PasswordHistory = nil
		if !isNull(c.PasswordHistory) {
			s := string(bytes.TrimSpace(c.PasswordHistory))
			dst.PasswordHistory = &s
		}
	}
	dst.Key = c.Key
	if dst.Key != nil && *dst.Key == "" {
		dst.Key = nil
	}
	dst.Reprompt = nil
	if c.Reprompt != nil && (*c.Reprompt == 0 || *c.Reprompt == 1) {
		r := *c.Reprompt
		dst.Reprompt = &r
	}
	return nil
}

// ---- responses ----

// cipherView carries the per-user parts of a cipher response.
type cipherView struct {
	Attachments   []*model.Attachment
	CollectionIDs []string
	// User-vault fields; omitted for organization listings (orgView).
	FolderID    string
	Favorite    bool
	ArchivedAt  *time.Time
	Access      flags
	OrgView     bool
	BaseURL     string
	ObjectName  string // default "cipherDetails"
	OmitDetails bool   // cipherMini: no collectionIds
}

func formatDate(t time.Time) string { return store.FormatTime(t) }

func nullableDate(t *time.Time) any {
	if t == nil {
		return nil
	}
	return formatDate(*t)
}

// validateDate normalizes a client date like upstream validate_and_format_date.
func validateDate(s string) string {
	t, ok := parseDate(s)
	if !ok {
		return "1970-01-01T00:00:00.000000Z"
	}
	return formatDate(t)
}

// dateOrNil renders a stored date member: a valid date string normalised,
// anything else null. Rows written before typed members were validated may
// hold other values, and a client that parses them fails for every member
// the cipher is shared with.
func dateOrNil(v any) any {
	s, ok := v.(string)
	if !ok {
		return nil
	}
	if _, ok := parseDate(s); !ok {
		return nil
	}
	return validateDate(s)
}

// boolOrNil keeps a stored boolean and renders anything else as null.
func boolOrNil(v any) any {
	if b, ok := v.(bool); ok {
		return b
	}
	return nil
}

// enumOrNil renders a stored enum or integer as a number in min..max (old
// clients sent numeric strings), anything else as null.
func enumOrNil(v any, min, max int64) any {
	var n int64
	var err error
	switch x := v.(type) {
	case json.Number:
		n, err = strconv.ParseInt(string(x), 10, 64)
	case string:
		n, err = strconv.ParseInt(x, 10, 64)
	default:
		return nil
	}
	if err != nil || n < min || n > max {
		return nil
	}
	return n
}

// lcaseFirstKeys lowercases the first letter of every object key, recursively.
func lcaseFirstKeys(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[lcaseFirst(k)] = lcaseFirstKeys(val)
		}
		return out
	case []any:
		for i := range x {
			x[i] = lcaseFirstKeys(x[i])
		}
		return x
	}
	return v
}

func lcaseFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 || r == utf8.RuneError {
		return s
	}
	return string(unicode.ToLower(r)) + s[n:]
}

// displaySize renders a byte count like upstream get_display_size.
func displaySize(n int64) string {
	units := []string{"bytes", "KB", "MB", "GB", "TB", "PB"}
	size := float64(n)
	i := 0
	for size > 1024 && i < len(units)-1 {
		size /= 1024
		i++
	}
	if math.IsInf(size, 0) || math.IsNaN(size) {
		return strconv.FormatInt(n, 10) + " bytes"
	}
	return strconv.FormatFloat(size, 'f', 2, 64) + " " + units[i]
}

// attachmentJSON is upstream's AttachmentResponseModel. url is the
// download location: the plain file route (useless without a token) in
// listings, a signed one from the attachment routes.
func attachmentJSON(a *model.Attachment, url string) map[string]any {
	return map[string]any{
		"id":       a.ID,
		"url":      url,
		"fileName": a.FileName,
		"size":     strconv.FormatInt(a.FileSize, 10),
		"sizeName": displaySize(a.FileSize),
		"key":      a.AKey,
		"object":   "attachment",
	}
}

func attachmentBaseURL(base string, a *model.Attachment) string {
	return base + "/attachments/" + a.CipherID + "/" + a.ID
}

// typeDataJSON returns the per-type object with the fixups that keep
// clients working on old or malformed data (upstream legacy_type_data_json).
func typeDataJSON(c *model.Cipher) any {
	v, err := decodeAny([]byte(c.Data))
	m, ok := v.(map[string]any)
	if err != nil || !ok {
		m = map[string]any{}
	} else {
		if lm, ok := lcaseFirstKeys(m).(map[string]any); ok {
			m = lm
		}
	}
	switch c.Type {
	case typeLogin:
		m["uri"] = nil
		if uris, ok := m["uris"].([]any); ok && len(uris) > 0 {
			for _, u := range uris {
				um, ok := u.(map[string]any)
				if !ok {
					continue
				}
				um["match"] = enumOrNil(um["match"], 0, 5)
			}
			if first, ok := uris[0].(map[string]any); ok {
				m["uri"] = first["uri"]
			}
		}
		if v, ok := m["passwordRevisionDate"]; ok {
			m["passwordRevisionDate"] = dateOrNil(v)
		}
		for _, k := range []string{"autofillOnPageLoad", "httpAuthenticationEnabled"} {
			if v, ok := m[k]; ok {
				m[k] = boolOrNil(v)
			}
		}
		if creds, ok := m["fido2Credentials"].([]any); ok {
			for _, c := range creds {
				if cm, ok := c.(map[string]any); ok {
					if v, ok := cm["creationDate"]; ok {
						cm["creationDate"] = dateOrNil(v)
					}
				}
			}
		}
	case typeSecureNote:
		if _, ok := m["type"].(json.Number); !ok {
			m = map[string]any{"type": 0}
		}
	case typeSSHKey:
		for _, k := range []string{"keyFingerprint", "privateKey", "publicKey"} {
			if s, _ := m[k].(string); s == "" {
				return nil
			}
		}
	}
	return m
}

func fieldsJSON(c *model.Cipher) any {
	if c.Fields == nil {
		return nil
	}
	out := []any{}
	v, err := decodeAny([]byte(*c.Fields))
	arr, ok := v.([]any)
	if err != nil || !ok {
		return out
	}
	for _, f := range arr {
		fm, ok := lcaseFirstKeys(f).(map[string]any)
		if !ok {
			continue
		}
		// A string type breaks some clients; unknown types fall back to the
		// hidden type 1 so nothing is shown by accident.
		if t := enumOrNil(fm["type"], 0, 3); t != nil {
			fm["type"] = t
		} else {
			fm["type"] = int64(1)
		}
		if v, ok := fm["linkedId"]; ok {
			fm["linkedId"] = enumOrNil(v, math.MinInt32, math.MaxInt32)
		}
		out = append(out, fm)
	}
	return out
}

func passwordHistoryJSON(c *model.Cipher) any {
	if c.PasswordHistory == nil {
		return nil
	}
	out := []any{}
	v, err := decodeAny([]byte(*c.PasswordHistory))
	arr, ok := v.([]any)
	if err != nil || !ok {
		return out
	}
	for _, e := range arr {
		em, ok := lcaseFirstKeys(e).(map[string]any)
		if !ok {
			continue
		}
		if _, ok := em["password"].(string); !ok {
			continue
		}
		if d := dateOrNil(em["lastUsedDate"]); d != nil {
			em["lastUsedDate"] = d
		} else {
			em["lastUsedDate"] = "1970-01-01T00:00:00.000000Z"
		}
		out = append(out, em)
	}
	return out
}

// cipherJSON is upstream's cipherDetails response.
func cipherJSON(c *model.Cipher, v cipherView) map[string]any {
	var atts any
	if len(v.Attachments) > 0 {
		list := make([]any, 0, len(v.Attachments))
		for _, a := range v.Attachments {
			list = append(list, attachmentJSON(a, attachmentBaseURL(v.BaseURL, a)))
		}
		atts = list
	}
	reprompt := 0
	if c.Reprompt != nil && (*c.Reprompt == 0 || *c.Reprompt == 1) {
		reprompt = *c.Reprompt
	}
	obj := v.ObjectName
	if obj == "" {
		obj = "cipherDetails"
	}
	cols := v.CollectionIDs
	if cols == nil {
		cols = []string{}
	}
	out := map[string]any{
		"object":              obj,
		"id":                  c.ID,
		"type":                c.Type,
		"creationDate":        formatDate(c.CreatedAt),
		"revisionDate":        formatDate(c.UpdatedAt),
		"deletedDate":         nullableDate(c.DeletedAt),
		"reprompt":            reprompt,
		"organizationId":      c.OrgID,
		"key":                 c.Key,
		"attachments":         atts,
		"organizationUseTotp": true,
		"name":                c.Name,
		"notes":               c.Notes,
		"fields":              fieldsJSON(c),
		"passwordHistory":     passwordHistoryJSON(c),
		"data":                nil,
	}
	if !v.OmitDetails {
		out["collectionIds"] = cols
	}
	for _, k := range typeKeys {
		out[k] = nil
	}
	if !v.OrgView && !v.OmitDetails {
		var folder any
		if v.FolderID != "" {
			folder = v.FolderID
		}
		out["folderId"] = folder
		out["favorite"] = v.Favorite
		out["archivedDate"] = nullableDate(v.ArchivedAt)
		out["edit"] = !v.Access.ReadOnly
		out["viewPassword"] = !v.Access.HidePasswords
		out["permissions"] = map[string]any{
			"delete":  !v.Access.ReadOnly || v.Access.Manage,
			"restore": !v.Access.ReadOnly || v.Access.Manage,
		}
	}
	if key, ok := typeKeys[c.Type]; ok {
		if isBlob(c.Data) {
			out["data"] = c.Data
			out["name"] = nil
		} else {
			out[key] = typeDataJSON(c)
		}
	}
	return out
}

// ReadOnlyCipherJSON renders another user's personal cipher read-only in the
// "cipherDetails" shape (the emergency access view): no folder or favorite
// of the owner, edit false, passwords visible. Attachment URLs carry no
// token; the client asks for a signed one per attachment (DownloadURL).
// Callers must have checked that the viewer may see the cipher.
func ReadOnlyCipherJSON(d *app.Deps, c *model.Cipher, atts []*model.Attachment) map[string]any {
	return cipherJSON(c, cipherView{Attachments: atts, BaseURL: d.Config.Domain, Access: flags{ReadOnly: true}})
}
