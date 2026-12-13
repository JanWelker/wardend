package app

import (
	"context"
	"time"

	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/store"
)

// Events of a SecurityNotice: the security settings of an account whose
// change is mailed to the account's address.
const (
	SecurityPasswordChanged   = "password"              // master password changed
	SecurityKDFChanged        = "kdf"                   // KDF settings (and master password) changed
	SecurityEmailChanged      = "email"                 // account email changed; mailed to the old address
	SecurityKeysRotated       = "keys-rotated"          // account encryption key rotated
	SecurityTwoFactorEnabled  = "twofactor-enabled"     // first two-step login method set up
	SecurityTwoFactorAdded    = "twofactor-added"       // a further method set up
	SecurityTwoFactorRemoved  = "twofactor-removed"     // a method removed, others remain
	SecurityTwoFactorDisabled = "twofactor-disabled"    // the last method removed
	SecurityTwoFactorAdmin    = "twofactor-admin"       // two-step login removed by the server administrator
	SecurityPasskeyAdded      = "passkey-added"         // log-in passkey registered
	SecurityPasskeyRemoved    = "passkey-removed"       // log-in passkey deleted
	SecurityRecoveryCode      = "recovery-code"         // recovery code shown (issues a new one)
	SecurityAPIKey            = "api-key"               // personal API key shown or rotated (issues a new one)
	SecuritySessions          = "sessions-deauthorized" // every session ended
)

// SecurityNotice describes one security setting change of an account. IP is
// empty and DeviceType negative when the change was not made from a session
// of the user (administrator actions).
type SecurityNotice struct {
	Event      string
	IP         string
	At         time.Time
	DeviceName string
	DeviceType int
}

// NotifySecurityChange mails the account's address that event happened, from
// the client address and device of the request. Call it after the change
// committed. It never fails the request: with mail off the mailer discards
// it, a full queue or a failure is logged, and a recipient that already got
// the per-recipient hourly budget of mails of this event (Limits.MailRecipient)
// gets no further one, so a client that repeats an action cannot flood the
// mailbox. The first mails of a burst still arrive, which is what matters.
func (d *Deps) NotifySecurityChange(ctx context.Context, to, event string) {
	n := SecurityNotice{Event: event, IP: httpx.ClientIPString(ctx), At: d.Now(), DeviceType: -1}
	if id := auth.FromContext(ctx); id != nil && id.Device != nil {
		n.DeviceName, n.DeviceType = id.Device.Name, id.Device.Type
	}
	d.NotifySecurityNotice(ctx, to, n)
}

// NotifySecurityNotice is NotifySecurityChange for a notice the caller
// filled in itself.
func (d *Deps) NotifySecurityNotice(ctx context.Context, to string, n SecurityNotice) {
	if d.Limits != nil && d.Limits.MailRecipient != nil &&
		!d.Limits.MailRecipient.Allow("security-"+n.Event+":"+store.NormalizeEmail(to)) {
		d.Log.Info("security notice suppressed by rate limit", "event", n.Event)
		return
	}
	Protect(d.Log, "security notice", func() {
		if err := d.Mailer.SendSecurityChange(context.WithoutCancel(ctx), to, n); err != nil {
			d.Log.Error("sending security notice", "event", n.Event, "err", httpx.LogErr(err))
		}
	})
}
