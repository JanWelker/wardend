package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/textproto"
	"time"
)

// transient reports whether a failed delivery is worth trying again: a 4xx
// reply of the server (greylisting, mailbox busy, shutting down) or a network
// failure (refused, reset, timed out, closed in the middle of the session).
// 5xx replies (rejected recipient, failed authentication, policy) and local
// refusals (no STARTTLS, certificate not valid, no AUTH mechanism) are final:
// repeating them cannot succeed and could lock the account or annoy the
// operator of the SMTP server. A cancelled context (shutdown) is final too.
func transient(err error) bool {
	if err == nil {
		return false
	}
	var te *textproto.Error
	if errors.As(err, &te) {
		return te.Code >= 400 && te.Code < 500
	}
	var cv *tls.CertificateVerificationError
	if errors.Is(err, context.Canceled) || errors.As(err, &cv) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne)
}

// sendOTPValidity is the lifetime of the emailed code that opens a Send
// (internal/api/sends otpTTL).
const sendOTPValidity = 5 * time.Minute

// maxAge is how long after it was queued a mail of this kind may still be
// delivered. Each kind has an implicit validity (a mailed code expires, an
// invitation token lapses); delivering later than that only produces a mail
// whose code or link no longer works. It never exceeds RetryMaxAge.
func (s *Settings) maxAge(kind string) time.Duration {
	var v time.Duration
	switch kind {
	case "TwoFactorEmail", "ProtectedActionToken":
		v = s.CodeExpiry
	case "SendOTP":
		v = sendOTPValidity
	case "VerifyEmail", "RegisterVerifyEmail", "WelcomeMustVerify", "DeleteAccount", "ChangeEmail", "ChangeEmailExisting":
		v = s.TokenLifetime
	case "OrgInvite", "EmergencyInvite":
		v = s.InvitationLifetime
	default:
		return s.RetryMaxAge
	}
	return min(v, s.RetryMaxAge)
}

// retryDelay is the wait after the n-th failed attempt: the base backoff
// doubled for every further attempt, at most 16 times the base.
func (s *Settings) retryDelay(n int) time.Duration {
	return s.RetryBackoff << min(max(n-1, 0), 4)
}
