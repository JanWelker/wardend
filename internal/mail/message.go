package mail

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"time"
	"unicode"
)

// sanitizeHeaderValue removes every control character (CR and LF included,
// plus the Unicode line separators) so a value can never start a new header
// line, and trims the result. It strips rather than rejects because the
// values (organization names, device names) are user-chosen and the mail is
// still worth sending.
func sanitizeHeaderValue(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r):
			// dropped
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// cleanText neutralises control characters in a value shown in a text body
// (newlines would let a hostile name fake extra lines of the mail).
func cleanText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// parseAddress validates a bare addr-spec and returns it. It rejects display
// names, quoted local parts, control characters, non-ASCII (no SMTPUTF8) and
// anything net/mail does not accept: it is deliberately stricter than RFC 5322
// because the result goes into an SMTP command and a header.
func parseAddress(s string) (string, error) {
	if s == "" || len(s) > 254 {
		return "", errors.New("invalid address")
	}
	for _, r := range s {
		if r <= 0x20 || r >= 0x7f || strings.ContainsRune(`"\<>(),;:[]`, r) {
			return "", errors.New("invalid address")
		}
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s || strings.Count(s, "@") != 1 {
		return "", errors.New("invalid address")
	}
	return a.Address, nil
}

// formatFrom renders the From header: an RFC 2047/quoted display name plus
// the validated address.
func formatFrom(name, addr string) (string, error) {
	a := mail.Address{Name: sanitizeHeaderValue(name), Address: addr}
	s := a.String()
	if strings.ContainsAny(s, "\r\n") {
		return "", errors.New("invalid from header")
	}
	return s, nil
}

// encodeSubject sanitises and RFC 2047 encodes a subject.
func encodeSubject(s string) string {
	s = sanitizeHeaderValue(s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return mime.QEncoding.Encode("utf-8", s)
}

type message struct {
	from, fromName string
	to             string
	subject        string
	text, html     string
	date           time.Time
}

func newMessageID(fromAddr string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	dom := fromAddr[strings.LastIndexByte(fromAddr, '@')+1:]
	return "<" + hex.EncodeToString(b[:]) + "@" + dom + ">", nil
}

func qpPart(mw *multipart.Writer, ctype, body string) error {
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", ctype+"; charset=utf-8")
	h.Set("Content-Transfer-Encoding", "quoted-printable")
	pw, err := mw.CreatePart(h)
	if err != nil {
		return err
	}
	q := quotedprintable.NewWriter(pw)
	if _, err := q.Write([]byte(body)); err != nil {
		return err
	}
	return q.Close()
}

// build renders the RFC 5322 message with CRLF line endings. Every header
// value is validated or encoded here, in one place.
func (m *message) build() ([]byte, error) {
	from, err := parseAddress(m.from)
	if err != nil {
		return nil, fmt.Errorf("from: %w", err)
	}
	to, err := parseAddress(m.to)
	if err != nil {
		return nil, fmt.Errorf("to: %w", err)
	}
	fromHdr, err := formatFrom(m.fromName, from)
	if err != nil {
		return nil, err
	}
	id, err := newMessageID(from)
	if err != nil {
		return nil, err
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := qpPart(mw, "text/plain", m.text); err != nil {
		return nil, err
	}
	if err := qpPart(mw, "text/html", m.html); err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	hdr := func(k, v string) { out.WriteString(k + ": " + v + "\r\n") }
	hdr("From", fromHdr)
	hdr("To", to)
	hdr("Subject", encodeSubject(m.subject))
	hdr("Date", m.date.UTC().Format(time.RFC1123Z))
	hdr("Message-ID", id)
	hdr("MIME-Version", "1.0")
	hdr("Auto-Submitted", "auto-generated")
	hdr("Content-Type", "multipart/alternative; boundary="+mw.Boundary())
	out.WriteString("\r\n")
	out.Write(body.Bytes())
	return out.Bytes(), nil
}
