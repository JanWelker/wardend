package mail

import (
	"crypto/tls"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/config"
)

// Settings is everything the SMTP sender needs. FromConfig fills it from the
// server configuration plus the mail-module variables read here.
type Settings struct {
	Host      string
	Port      int
	Security  string // "starttls", "force_tls" or "off"
	From      string // envelope and header sender address
	FromName  string
	Username  string
	Password  string
	Timeout   time.Duration // dial timeout; a whole session may take 2x
	HelloName string        // EHLO name; empty derives it from Domain
	Domain    string        // public base URL, used for links

	// Module variables (WARDEND_SMTP_*, read in Register).
	QueueSize          int           // pending mails before enqueue fails
	PriorityQueueSize  int           // pending security-critical mails (own lane)
	Workers            int           // concurrent SMTP sessions
	DrainTimeout       time.Duration // bound on flushing the queue at shutdown
	AcceptInvalidCerts bool          // WARDEND_SMTP_ACCEPT_INVALID_CERTS: disables certificate verification

	// Delivery retries (WARDEND_SMTP_RETRY_*). RetryAttempts counts every
	// delivery attempt of a mail, the first one included: 1 turns retries
	// off. Only transient failures are retried (see transient).
	RetryAttempts int
	RetryBackoff  time.Duration // wait after the first failure; doubles per attempt
	RetryMaxAge   time.Duration // no attempt starts later than this after queueing

	// Validity of the mails that carry a code or link, so they are not
	// delivered after it expired (see maxAge). FromConfig reads them from
	// the settings that decide the expiry in the other modules.
	CodeExpiry         time.Duration // WARDEND_EMAIL_2FA_EXPIRATION
	TokenLifetime      time.Duration // WARDEND_EMAIL_TOKEN_LIFETIME
	InvitationLifetime time.Duration // WARDEND_INVITATION_LIFETIME

	// TLS optionally supplies the base TLS config (tests inject a root
	// pool). MinVersion is always forced to at least TLS 1.2.
	TLS *tls.Config
}

// FromConfig builds Settings from the server config and reads the module's
// own variables through cfg.Lookup.
func FromConfig(cfg *config.Config) (Settings, error) {
	r := config.NewReader(cfg.Lookup)
	s := Settings{
		Host: cfg.SMTP.Host, Port: cfg.SMTP.Port, Security: cfg.SMTP.Security,
		From: cfg.SMTP.From, FromName: cfg.SMTP.FromName,
		Username: cfg.SMTP.Username, Password: cfg.SMTP.Password,
		Timeout: cfg.SMTP.Timeout, HelloName: cfg.SMTP.HelloName, Domain: cfg.Domain,
	}
	s.QueueSize = r.Int("WARDEND_SMTP_QUEUE_SIZE", 256, 1, 100_000)
	s.PriorityQueueSize = r.Int("WARDEND_SMTP_PRIORITY_QUEUE_SIZE", 64, 1, 100_000)
	s.Workers = r.Int("WARDEND_SMTP_WORKERS", 2, 1, 32)
	s.DrainTimeout = r.Duration("WARDEND_SMTP_DRAIN_TIMEOUT", 10*time.Second, time.Second, 5*time.Minute)
	s.AcceptInvalidCerts = r.Bool("WARDEND_SMTP_ACCEPT_INVALID_CERTS", false)
	s.RetryAttempts = r.Int("WARDEND_SMTP_RETRY_ATTEMPTS", 4, 1, 10)
	s.RetryBackoff = r.Duration("WARDEND_SMTP_RETRY_BACKOFF", 30*time.Second, time.Second, time.Hour)
	s.RetryMaxAge = r.Duration("WARDEND_SMTP_RETRY_MAX_AGE", time.Hour, time.Minute, 24*time.Hour)
	// Same variable and bounds as the twofactor module, which decides the expiry.
	s.CodeExpiry = r.Duration("WARDEND_EMAIL_2FA_EXPIRATION", 10*time.Minute, time.Minute, 24*time.Hour)
	s.TokenLifetime, s.InvitationLifetime = cfg.EmailTokenLifetime, cfg.InvitationLifetime
	if err := r.Err(); err != nil {
		return s, err
	}
	err := s.validate()
	return s, err
}

func (s *Settings) validate() error {
	switch s.Security {
	case "starttls", "force_tls", "off":
	default:
		return fmt.Errorf("mail: unknown security mode %q", s.Security)
	}
	if s.Host == "" || s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("mail: SMTP host/port not set")
	}
	if _, err := parseAddress(s.From); err != nil {
		return fmt.Errorf("mail: invalid from address: %w", err)
	}
	if strings.ContainsAny(s.Host, " \r\n\t/") {
		return fmt.Errorf("mail: invalid SMTP host")
	}
	// Credentials are only ever sent over TLS. Refusing at startup is
	// simpler and safer than an "insecure auth" switch.
	if s.Security == "off" && (s.Username != "" || s.Password != "") {
		return fmt.Errorf("mail: WARDEND_SMTP_SECURITY=off cannot be combined with SMTP credentials")
	}
	if s.Timeout <= 0 {
		s.Timeout = 15 * time.Second
	}
	if s.PriorityQueueSize <= 0 {
		s.PriorityQueueSize = 64
	}
	if s.QueueSize <= 0 {
		s.QueueSize = 256
	}
	if s.Workers <= 0 {
		s.Workers = 2
	}
	if s.DrainTimeout <= 0 {
		s.DrainTimeout = 10 * time.Second
	}
	if s.RetryAttempts <= 0 {
		s.RetryAttempts = 1 // a Settings value that never asked for retries gets none
	}
	if s.RetryBackoff <= 0 {
		s.RetryBackoff = 30 * time.Second
	}
	if s.RetryMaxAge <= 0 {
		s.RetryMaxAge = time.Hour
	}
	if s.CodeExpiry <= 0 {
		s.CodeExpiry = 10 * time.Minute
	}
	if s.TokenLifetime <= 0 {
		s.TokenLifetime = 24 * time.Hour
	}
	if s.InvitationLifetime <= 0 {
		s.InvitationLifetime = 5 * 24 * time.Hour
	}
	return nil
}

func (s *Settings) baseURL() string { return strings.TrimRight(s.Domain, "/") }

func (s *Settings) helloName() string {
	n := s.HelloName
	if n == "" {
		if u, err := url.Parse(s.Domain); err == nil {
			n = u.Hostname()
		}
	}
	n = sanitizeHeaderValue(n)
	if n == "" || strings.ContainsAny(n, " <>") {
		return "localhost"
	}
	return n
}
