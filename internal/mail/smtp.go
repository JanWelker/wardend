package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strconv"
	"strings"
)

// sender performs one SMTP session per message.
type sender struct {
	s Settings
}

func (c *sender) tlsConfig() *tls.Config {
	var cfg *tls.Config
	if c.s.TLS != nil {
		cfg = c.s.TLS.Clone()
	} else {
		cfg = &tls.Config{}
	}
	cfg.ServerName = c.s.Host
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	// Verification stays on unless the operator explicitly opted out.
	cfg.InsecureSkipVerify = c.s.AcceptInvalidCerts //nolint:gosec // G402: only when the operator sets WARDEND_SMTP_ACCEPT_INVALID_CERTS
	return cfg
}

// send delivers msg from one envelope sender to one recipient. The context
// bounds dial and the whole session (twice the configured timeout).
func (c *sender) send(ctx context.Context, from, to string, msg []byte) (err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*c.s.Timeout)
	defer cancel()
	addr := net.JoinHostPort(c.s.Host, strconv.Itoa(c.s.Port))
	d := net.Dialer{Timeout: c.s.Timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("smtp dial: %w", err)
	}
	if c.s.Security == "force_tls" {
		tc := tls.Client(conn, c.tlsConfig())
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return fmt.Errorf("smtp tls handshake: %w", err)
		}
		conn = tc
	}
	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			_ = conn.Close()
			return fmt.Errorf("smtp set deadline: %w", err)
		}
	}
	// Closing the connection unblocks any read/write when ctx ends.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()
	defer conn.Close()

	cl, err := smtp.NewClient(conn, c.s.Host)
	if err != nil {
		return fmt.Errorf("smtp greeting: %w", err)
	}
	if err := cl.Hello(c.s.helloName()); err != nil {
		return fmt.Errorf("smtp ehlo: %w", err)
	}
	if c.s.Security == "starttls" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			// Never fall back to plaintext.
			return errors.New("smtp: server does not offer STARTTLS")
		}
		if err := cl.StartTLS(c.tlsConfig()); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	if c.s.Username != "" || c.s.Password != "" {
		if _, tlsOn := cl.TLSConnectionState(); !tlsOn {
			return errors.New("smtp: refusing to authenticate without TLS")
		}
		a, err := c.pickAuth(cl)
		if err != nil {
			return err
		}
		if err := cl.Auth(a); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := cl.Mail(from); err != nil {
		return fmt.Errorf("smtp mail: %w", err)
	}
	if err := cl.Rcpt(to); err != nil {
		return fmt.Errorf("smtp rcpt: %w", err)
	}
	w, err := cl.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp data end: %w", err)
	}
	_ = cl.Quit()
	return nil
}

func (c *sender) pickAuth(cl *smtp.Client) (smtp.Auth, error) {
	ok, params := cl.Extension("AUTH")
	if !ok {
		return nil, errors.New("smtp: server offers no AUTH")
	}
	mechs := strings.Fields(strings.ToUpper(params))
	has := func(m string) bool {
		for _, x := range mechs {
			if x == m {
				return true
			}
		}
		return false
	}
	switch {
	case has("PLAIN"):
		return &tlsAuth{user: c.s.Username, pass: c.s.Password, mech: "PLAIN"}, nil
	case has("LOGIN"):
		return &tlsAuth{user: c.s.Username, pass: c.s.Password, mech: "LOGIN"}, nil
	}
	return nil, errors.New("smtp: no supported AUTH mechanism (PLAIN, LOGIN)")
}

// tlsAuth implements AUTH PLAIN and LOGIN and refuses to start on a
// connection that is not TLS (second line of defence next to the check in send).
type tlsAuth struct {
	user, pass, mech string
}

func (a *tlsAuth) Start(si *smtp.ServerInfo) (proto string, toServer []byte, err error) {
	if !si.TLS {
		return "", nil, errors.New("smtp: refusing to send credentials without TLS")
	}
	if a.mech == "PLAIN" {
		return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
	}
	return "LOGIN", nil, nil
}

func (a *tlsAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more || a.mech == "PLAIN" {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSpace(string(fromServer))) {
	case "username:":
		return []byte(a.user), nil
	case "password:":
		return []byte(a.pass), nil
	}
	return nil, errors.New("smtp: unexpected LOGIN challenge")
}
