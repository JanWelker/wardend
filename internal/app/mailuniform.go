package app

import (
	"context"
	"time"

	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/store"
)

// EnumerationFloor is how long the unauthenticated mail endpoints take,
// whether or not the account exists and whether or not a mail goes out.
const EnumerationFloor = time.Second

// Unauthenticated mail kinds, the keys of the per-recipient mail limit.
const (
	MailKindRegisterVerify = "register-verify"
	MailKindDeleteRecover  = "delete-recover"
	MailKindPasswordHint   = "password-hint"
	// MailKindChangeEmail is used by the authenticated email-change start, for
	// the token mail and the notice to an existing owner alike.
	MailKindChangeEmail = "change-email"
	// MailKindVerifyEmail is the authenticated "send me the verification mail again".
	MailKindVerifyEmail = "verify-email"
	// MailKindSendOTP is the code mail of an e-mail protected Send.
	MailKindSendOTP = "send-otp"
)

// MailAllowed charges one mail of kind to the normalised recipient and to
// the global hourly budget of unauthenticated mails. Endpoints that mail an
// address a caller names and do not need MailUniformly's uniform timing (the
// answer is the same either way) call it directly and drop the mail when it
// says no.
func (d *Deps) MailAllowed(kind, to string) bool {
	if d.Limits == nil || d.Limits.MailRecipient == nil {
		return true
	}
	if !d.Limits.MailRecipient.Allow(kind + ":" + store.NormalizeEmail(to)) {
		return false
	}
	return d.Limits.MailUnauth.Allow("all")
}

// MailUniformly is for endpoints anyone can call that mail an address they
// name (registration verification, delete-recover, password hint). send may
// be nil when there is nothing to send (unknown account). The mail is only
// sent while the per-recipient (default 3 an hour per kind) and the global
// hourly budget allow it; otherwise it is dropped silently. Either way the
// call returns after exactly EnumerationFloor, so neither the status nor the
// timing tells whether the account exists, whether a limit was hit or how
// slow SMTP is. A send still running at the floor continues in the
// background; failures are only logged. Deviation from upstream, which
// answers faster for unknown emails and has no per-recipient limit.
func (d *Deps) MailUniformly(ctx context.Context, kind, to string, send func(context.Context) error) {
	deadline := time.Now().Add(EnumerationFloor)
	if send != nil && !d.MailAllowed(kind, to) {
		d.Log.Info("mail suppressed by rate limit", "mail", kind)
		send = nil
	}
	if send != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			mctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
			defer cancel()
			// send is the caller's code and may outlive the request.
			Protect(d.Log, "mail "+kind, func() {
				if err := send(mctx); err != nil {
					d.Log.Error("sending mail", "mail", kind, "err", httpx.LogErr(err))
				}
			})
		}()
		select {
		case <-done:
		case <-time.After(time.Until(deadline)):
		}
	}
	time.Sleep(time.Until(deadline))
}
