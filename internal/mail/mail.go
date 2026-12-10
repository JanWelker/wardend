// Package mail implements app.Mailer over SMTP with html/template mails.
//
// Mails are rendered when requested and delivered by a bounded worker pool,
// so request latency never depends on the SMTP server. Security stance:
// STARTTLS is mandatory in "starttls" mode (no downgrade), TLS >= 1.2 with
// certificate verification, credentials only over TLS, every header value
// sanitised, user-controlled values escaped by html/template.
package mail

import (
	"context"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/httpx"
)

// Register installs the SMTP mailer as d.Mailer when d.Config.MailEnabled().
// It runs before every API module. Without SMTP the recording/no-op mailer
// stays and d.Config.MailEnabled() is false for modules that need mail.
//
// The installed Mailer implements Closer; the server drains it on shutdown.
// With d.KeepMailer the settings are validated but the injected mailer stays.
func Register(_ *httpx.Router, d *app.Deps) error {
	if !d.Config.MailEnabled() {
		return nil
	}
	s, err := FromConfig(d.Config)
	if err != nil {
		return err
	}
	if s.Security == "off" {
		d.Log.Warn("SMTP security is off: mail is sent in clear text; use only on a trusted local network")
	}
	if d.KeepMailer {
		return nil // FromConfig validated the settings
	}
	if s.AcceptInvalidCerts {
		d.Log.Warn("WARDEND_SMTP_ACCEPT_INVALID_CERTS is set: SMTP server certificates are NOT verified, mail and credentials can be intercepted")
	}
	m, err := New(s, d.Log, d.Clock.Now)
	if err != nil {
		return err
	}
	d.Mailer = m
	return nil
}

// Closer is implemented by the mailer Register installs.
type Closer interface {
	Close(ctx context.Context) error
}
