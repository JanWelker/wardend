package sends

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Send types and auth types as used by clients.
const (
	typeText = 0
	typeFile = 1

	authEmail    = 0
	authPassword = 1
	authNone     = 2
)

// accessID is the id recipients see in a send link: the UUID bytes in
// unpadded base64url.
func accessID(sendID string) string {
	u, err := uuid.Parse(sendID)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(u[:])
}

// parseSendRef maps an access id (or, for old clients, a plain UUID) to the
// send id. ok is false for anything else.
func parseSendRef(s string) (string, bool) {
	if len(s) == 36 {
		u, err := uuid.Parse(s)
		if err != nil {
			return "", false
		}
		return u.String(), true
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 16 {
		return "", false
	}
	u, err := uuid.FromBytes(b)
	if err != nil {
		return "", false
	}
	return u.String(), true
}

// lowerFirstKeys lowercases the first letter of every object key,
// recursively, so PascalCase data from older clients is stored the way
// current clients read it.
func lowerFirstKeys(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if k != "" {
				r, n := utf8.DecodeRuneInString(k)
				k = string(unicode.ToLower(r)) + k[n:]
			}
			out[k] = lowerFirstKeys(val)
		}
		return out
	case []any:
		for i := range x {
			x[i] = lowerFirstKeys(x[i])
		}
	}
	return v
}

// lowerFirstKeysMap is lowerFirstKeys for an object; the result is always an object.
func lowerFirstKeysMap(m map[string]any) map[string]any {
	out, _ := lowerFirstKeys(m).(map[string]any)
	return out
}

// parseData parses a stored (or client supplied) data object.
func parseData(raw string) map[string]any {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil || m == nil {
		return map[string]any{}
	}
	return lowerFirstKeysMap(m)
}

// fileMeta is what the server needs from a file send's data.
type fileMeta struct {
	ID        string
	Size      int64
	Validated bool
}

func fileMetaOf(data map[string]any) fileMeta {
	m := fileMeta{Validated: true}
	m.ID, _ = data["id"].(string)
	switch s := data["size"].(type) {
	case float64:
		m.Size = int64(s)
	case string:
		m.Size, _ = strconv.ParseInt(s, 10, 64)
	}
	if v, ok := data["validated"].(bool); ok {
		m.Validated = v
	}
	return m
}

// displaySize renders a byte count like official clients' "sizeName".
func displaySize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d Bytes", n)
	}
	f := float64(n)
	for _, u := range []string{"KB", "MB", "GB", "TB"} {
		f /= unit
		if f < unit || u == "TB" {
			return fmt.Sprintf("%.2f %s", f, u)
		}
	}
	return ""
}

// clientData is the data object as shown to clients: size as a string
// (mobile clients expect that) and without server-internal fields.
func clientData(s *model.Send) map[string]any {
	d := parseData(s.Data)
	delete(d, "validated")
	if sz, ok := d["size"].(float64); ok {
		d["size"] = strconv.FormatInt(int64(sz), 10)
	}
	return d
}

func splitData(s *model.Send) (text, file any) {
	d := clientData(s)
	if s.Type == typeFile {
		return nil, d
	}
	return d, nil
}

// ownerView is the send as its owner sees it.
func ownerView(s *model.Send) map[string]any {
	text, file := splitData(s)
	// The stored password hash is never sent back; clients only test the
	// field for presence. (Upstream returns the hash, which helps nobody.)
	var password any
	if len(s.PasswordHash) > 0 {
		password = "*"
	}
	return map[string]any{
		"id":             s.ID,
		"accessId":       accessID(s.ID),
		"type":           s.Type,
		"name":           s.Name,
		"notes":          s.Notes,
		"text":           text,
		"file":           file,
		"key":            s.AKey,
		"maxAccessCount": s.MaxAccessCount,
		"accessCount":    s.AccessCount,
		"password":       password,
		"authType":       s.AuthType,
		"disabled":       s.Disabled,
		"hideEmail":      s.HideEmail != nil && *s.HideEmail,
		"emails":         s.Emails,
		"revisionDate":   store.FormatTime(s.RevisionDate),
		"expirationDate": fmtOpt(s.ExpirationDate),
		"deletionDate":   store.FormatTime(s.DeletionDate),
		"object":         "send",
	}
}

// accessView is the send as a recipient sees it. creator is the email to
// show, "" for none.
func accessView(s *model.Send, creator string) map[string]any {
	text, file := splitData(s)
	var ci any
	if creator != "" {
		ci = creator
	}
	return map[string]any{
		"id":                accessID(s.ID),
		"type":              s.Type,
		"authType":          s.AuthType,
		"name":              s.Name,
		"text":              text,
		"file":              file,
		"expirationDate":    fmtOpt(s.ExpirationDate),
		"creatorIdentifier": ci,
		"object":            "send-access",
	}
}

// normalizeEmails lowercases, trims and de-duplicates a comma separated list.
func normalizeEmails(s string) (list string, count int) {
	seen := map[string]bool{}
	var out []string
	for _, e := range strings.Split(s, ",") {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || seen[e] {
			continue
		}
		seen[e] = true
		out = append(out, e)
	}
	return strings.Join(out, ","), len(out)
}

func emailListed(list, email string) bool {
	for _, e := range strings.Split(list, ",") {
		if e == email {
			return true
		}
	}
	return false
}
