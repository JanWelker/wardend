package app

import (
	"context"
	"sync"
	"time"
)

// Mailer sends every mail the server sends. The mail module implements it
// over SMTP with html/template mails; until then NopMailer is used. Methods
// return an error only for failures the caller must react to (e.g.
// RequireDeviceEmail); most callers log and continue.
//
// Tokens passed here are already the final secrets to embed in links; the
// mailer builds URLs from Config.Domain.
type Mailer interface {
	// Account lifecycle
	SendWelcome(ctx context.Context, to string) error
	SendWelcomeMustVerify(ctx context.Context, to, userID, token string) error
	SendVerifyEmail(ctx context.Context, to, userID, token string) error
	SendRegisterVerifyEmail(ctx context.Context, to, token string) error
	SendPasswordHint(ctx context.Context, to string, hint *string) error
	SendDeleteAccount(ctx context.Context, to, userID, token string) error
	SendChangeEmail(ctx context.Context, to, token string) error
	SendChangeEmailExisting(ctx context.Context, to, actingAddress string) error
	SendNewDeviceLoggedIn(ctx context.Context, to, ip string, at time.Time, deviceName string, deviceType int) error
	// SendAuthRequestLogin tells the user that a device logged in through a
	// login-with-device request approved by another device (approverType -1
	// when the approving device is unknown).
	SendAuthRequestLogin(ctx context.Context, to, ip string, at time.Time, deviceName string, deviceType int, approverName string, approverType int) error
	// SendLoginLockout tells the user that repeated wrong master passwords
	// paused password logins of the account until until: on every new
	// device (deviceName empty, deviceType -1), or on the named device only.
	SendLoginLockout(ctx context.Context, to, ip string, at, until time.Time, deviceName string, deviceType int) error

	// Two-factor
	SendTwoFactorEmail(ctx context.Context, to, token string) error
	SendIncompleteTwoFactorLogin(ctx context.Context, to, ip string, at time.Time, deviceName string, deviceType int) error
	SendRecoverTwoFactor(ctx context.Context, to, ip string, at time.Time) error
	// SendTwoFactorLockout tells the user that repeated wrong second factors
	// (after a correct master password) locked two-step login until until.
	SendTwoFactorLockout(ctx context.Context, to, ip string, at, until time.Time) error
	SendProtectedActionToken(ctx context.Context, to, token string) error

	// Organizations (also used for admin invitations, with OrgName = config InvitationOrgName)
	SendOrgInvite(ctx context.Context, inv OrgInvite) error
	SendOrgInviteAccepted(ctx context.Context, to, newUserEmail, orgName string) error
	SendOrgInviteConfirmed(ctx context.Context, to, orgName string) error
	SendTwoFactorRemovedFromOrg(ctx context.Context, to, orgName string) error
	SendSingleOrgRemovedFromOrg(ctx context.Context, to, orgName string) error
	SendAdminResetPassword(ctx context.Context, to, userName, orgName string, resetPassword, resetTwoFactor bool) error

	// Emergency access
	SendEmergencyInvite(ctx context.Context, to, userID, emergencyID, grantorName, grantorEmail, token string) error
	SendEmergencyInviteAccepted(ctx context.Context, to, granteeEmail string) error
	SendEmergencyInviteConfirmed(ctx context.Context, to, grantorName string) error
	SendEmergencyRecoveryInitiated(ctx context.Context, to, granteeName, accessType string, waitDays int) error
	SendEmergencyRecoveryApproved(ctx context.Context, to, grantorName string) error
	SendEmergencyRecoveryRejected(ctx context.Context, to, grantorName string) error
	SendEmergencyRecoveryReminder(ctx context.Context, to, granteeName, accessType string, daysLeft int) error
	SendEmergencyRecoveryTimedOut(ctx context.Context, to, granteeName, accessType string) error
	// SendEmergencyAccessNotice tells a grantor about a step of one of their
	// grants that they may not have taken themselves (wardend addition).
	SendEmergencyAccessNotice(ctx context.Context, to string, n EmergencyNotice) error

	// Security settings
	// SendSecurityChange tells the account's address that a security setting
	// changed (see SecurityNotice). It carries no secret and no link.
	SendSecurityChange(ctx context.Context, to string, n SecurityNotice) error

	// Sends
	SendSendOTP(ctx context.Context, to, code string) error

	// Admin
	SendTest(ctx context.Context, to string) error
}

// AdminInviteID is the organization and member id of an admin invitation
// (an OrgInvite that invites to the server, not to an organization). The
// mailer renders it as a plain invitation to register; orgs ignores it.
const AdminInviteID = "00000000-0000-0000-0000-000000000000"

// OrgInvite describes an organization (or admin) invitation mail.
type OrgInvite struct {
	To             string
	UserID         string
	OrgID          string
	MemberID       string
	OrgName        string
	InvitedByEmail *string
	Token          string
	// ExistingUser is true when the invited address already has an account
	// (a private key); the web vault needs it to pick login over signup.
	ExistingUser bool
}

// EmergencyNotice is a notice to a grantor about one of their emergency
// access grants. Every step that moves a grant toward access to the account
// is mailed to the grantor, whoever took it, so that a stolen access token
// used to set up a takeover does not go unnoticed (see the emergency module).
type EmergencyNotice struct {
	Event      string    // one of the EmergencyNotice* events
	Contact    string    // the grantee's name or email
	AccessType string    // "View" or "Takeover"
	WaitDays   int       // wait time of the grant
	ActiveFrom time.Time // end of the cooling-off; zero when not relevant
}

// Events of an EmergencyNotice.
const (
	EmergencyNoticeInvited       = "invited"       // a contact was added
	EmergencyNoticeChanged       = "changed"       // type or wait time changed
	EmergencyNoticeConfirmed     = "confirmed"     // the contact was confirmed (got the key)
	EmergencyNoticeApproved      = "approved"      // a request was approved by hand
	EmergencyNoticeTakeover      = "takeover"      // the contact started the takeover
	EmergencyNoticePasswordReset = "passwordReset" // the contact set a new master password
	EmergencyNoticeCancelled     = "cancelled"     // a request was cancelled: security stamp changed
	EmergencyNoticeUnconfirmed   = "unconfirmed"   // a fresh confirmation was undone: security stamp changed
)

// SentMail is one recorded mail.
type SentMail struct {
	Kind string // method name without "Send", e.g. "Welcome", "VerifyEmail"
	To   string
	Args map[string]any // the remaining arguments by name, including tokens
}

// RecordingMailer records every mail instead of sending it. Tests read
// tokens from it; production uses it as the no-op when SMTP is off.
type RecordingMailer struct {
	// Discard drops mails instead of recording them. The server's default
	// mailer sets it, so tokens in mails are never kept in memory.
	Discard bool
	mu      sync.Mutex
	sent    []SentMail
}

// NopMailer is the mailer used when mail is disabled.
type NopMailer = RecordingMailer

// Sent returns a copy of all recorded mails.
func (m *RecordingMailer) Sent() []SentMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]SentMail(nil), m.sent...)
}

// Last returns the most recent mail of kind to the address, if any.
func (m *RecordingMailer) Last(kind, to string) (SentMail, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.sent) - 1; i >= 0; i-- {
		if m.sent[i].Kind == kind && (to == "" || m.sent[i].To == to) {
			return m.sent[i], true
		}
	}
	return SentMail{}, false
}

// Reset forgets recorded mails.
func (m *RecordingMailer) Reset() {
	m.mu.Lock()
	m.sent = nil
	m.mu.Unlock()
}

func (m *RecordingMailer) rec(kind, to string, kv ...any) error {
	if m.Discard {
		return nil
	}
	args := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		if k, ok := kv[i].(string); ok {
			args[k] = kv[i+1]
		}
	}
	m.mu.Lock()
	// Bounded so a long-running server with mail off does not grow forever.
	if len(m.sent) >= 1000 {
		m.sent = m.sent[1:]
	}
	m.sent = append(m.sent, SentMail{Kind: kind, To: to, Args: args})
	m.mu.Unlock()
	return nil
}

func (m *RecordingMailer) SendWelcome(_ context.Context, to string) error {
	return m.rec("Welcome", to)
}
func (m *RecordingMailer) SendWelcomeMustVerify(_ context.Context, to, userID, token string) error {
	return m.rec("WelcomeMustVerify", to, "userID", userID, "token", token)
}
func (m *RecordingMailer) SendVerifyEmail(_ context.Context, to, userID, token string) error {
	return m.rec("VerifyEmail", to, "userID", userID, "token", token)
}
func (m *RecordingMailer) SendRegisterVerifyEmail(_ context.Context, to, token string) error {
	return m.rec("RegisterVerifyEmail", to, "token", token)
}
func (m *RecordingMailer) SendPasswordHint(_ context.Context, to string, hint *string) error {
	return m.rec("PasswordHint", to, "hint", hint)
}
func (m *RecordingMailer) SendDeleteAccount(_ context.Context, to, userID, token string) error {
	return m.rec("DeleteAccount", to, "userID", userID, "token", token)
}
func (m *RecordingMailer) SendChangeEmail(_ context.Context, to, token string) error {
	return m.rec("ChangeEmail", to, "token", token)
}
func (m *RecordingMailer) SendChangeEmailExisting(_ context.Context, to, acting string) error {
	return m.rec("ChangeEmailExisting", to, "acting", acting)
}
func (m *RecordingMailer) SendNewDeviceLoggedIn(_ context.Context, to, ip string, at time.Time, name string, typ int) error {
	return m.rec("NewDeviceLoggedIn", to, "ip", ip, "at", at, "deviceName", name, "deviceType", typ)
}
func (m *RecordingMailer) SendAuthRequestLogin(_ context.Context, to, ip string, at time.Time, name string, typ int, approver string, approverType int) error {
	return m.rec("AuthRequestLogin", to, "ip", ip, "at", at, "deviceName", name, "deviceType", typ,
		"approverName", approver, "approverType", approverType)
}
func (m *RecordingMailer) SendLoginLockout(_ context.Context, to, ip string, at, until time.Time, name string, typ int) error {
	return m.rec("LoginLockout", to, "ip", ip, "at", at, "until", until, "deviceName", name, "deviceType", typ)
}
func (m *RecordingMailer) SendTwoFactorEmail(_ context.Context, to, token string) error {
	return m.rec("TwoFactorEmail", to, "token", token)
}
func (m *RecordingMailer) SendIncompleteTwoFactorLogin(_ context.Context, to, ip string, at time.Time, name string, typ int) error {
	return m.rec("IncompleteTwoFactorLogin", to, "ip", ip, "at", at, "deviceName", name, "deviceType", typ)
}
func (m *RecordingMailer) SendRecoverTwoFactor(_ context.Context, to, ip string, at time.Time) error {
	return m.rec("RecoverTwoFactor", to, "ip", ip, "at", at)
}
func (m *RecordingMailer) SendTwoFactorLockout(_ context.Context, to, ip string, at, until time.Time) error {
	return m.rec("TwoFactorLockout", to, "ip", ip, "at", at, "until", until)
}
func (m *RecordingMailer) SendProtectedActionToken(_ context.Context, to, token string) error {
	return m.rec("ProtectedActionToken", to, "token", token)
}
func (m *RecordingMailer) SendOrgInvite(_ context.Context, inv OrgInvite) error {
	return m.rec("OrgInvite", inv.To, "invite", inv, "token", inv.Token)
}
func (m *RecordingMailer) SendOrgInviteAccepted(_ context.Context, to, newUser, org string) error {
	return m.rec("OrgInviteAccepted", to, "newUserEmail", newUser, "orgName", org)
}
func (m *RecordingMailer) SendOrgInviteConfirmed(_ context.Context, to, org string) error {
	return m.rec("OrgInviteConfirmed", to, "orgName", org)
}
func (m *RecordingMailer) SendTwoFactorRemovedFromOrg(_ context.Context, to, org string) error {
	return m.rec("TwoFactorRemovedFromOrg", to, "orgName", org)
}
func (m *RecordingMailer) SendSingleOrgRemovedFromOrg(_ context.Context, to, org string) error {
	return m.rec("SingleOrgRemovedFromOrg", to, "orgName", org)
}
func (m *RecordingMailer) SendAdminResetPassword(_ context.Context, to, user, org string, resetPassword, resetTwoFactor bool) error {
	return m.rec("AdminResetPassword", to, "userName", user, "orgName", org, "resetMasterPassword", resetPassword, "resetTwoFactor", resetTwoFactor)
}
func (m *RecordingMailer) SendEmergencyInvite(_ context.Context, to, userID, emerID, grantorName, grantorEmail, token string) error {
	return m.rec("EmergencyInvite", to, "userID", userID, "emergencyID", emerID, "grantorName", grantorName,
		"grantorEmail", grantorEmail, "token", token)
}
func (m *RecordingMailer) SendEmergencyInviteAccepted(_ context.Context, to, grantee string) error {
	return m.rec("EmergencyInviteAccepted", to, "granteeEmail", grantee)
}
func (m *RecordingMailer) SendEmergencyInviteConfirmed(_ context.Context, to, grantor string) error {
	return m.rec("EmergencyInviteConfirmed", to, "grantorName", grantor)
}
func (m *RecordingMailer) SendEmergencyRecoveryInitiated(_ context.Context, to, grantee, typ string, wait int) error {
	return m.rec("EmergencyRecoveryInitiated", to, "granteeName", grantee, "accessType", typ, "waitDays", wait)
}
func (m *RecordingMailer) SendEmergencyRecoveryApproved(_ context.Context, to, grantor string) error {
	return m.rec("EmergencyRecoveryApproved", to, "grantorName", grantor)
}
func (m *RecordingMailer) SendEmergencyRecoveryRejected(_ context.Context, to, grantor string) error {
	return m.rec("EmergencyRecoveryRejected", to, "grantorName", grantor)
}
func (m *RecordingMailer) SendEmergencyRecoveryReminder(_ context.Context, to, grantee, typ string, left int) error {
	return m.rec("EmergencyRecoveryReminder", to, "granteeName", grantee, "accessType", typ, "daysLeft", left)
}
func (m *RecordingMailer) SendEmergencyAccessNotice(_ context.Context, to string, n EmergencyNotice) error {
	return m.rec("EmergencyAccessNotice", to, "event", n.Event, "contact", n.Contact, "accessType", n.AccessType,
		"waitDays", n.WaitDays, "activeFrom", n.ActiveFrom)
}
func (m *RecordingMailer) SendEmergencyRecoveryTimedOut(_ context.Context, to, grantee, typ string) error {
	return m.rec("EmergencyRecoveryTimedOut", to, "granteeName", grantee, "accessType", typ)
}
func (m *RecordingMailer) SendSecurityChange(_ context.Context, to string, n SecurityNotice) error {
	return m.rec("SecurityChange", to, "event", n.Event, "ip", n.IP, "at", n.At, "deviceName", n.DeviceName, "deviceType", n.DeviceType)
}
func (m *RecordingMailer) SendSendOTP(_ context.Context, to, code string) error {
	return m.rec("SendOTP", to, "code", code)
}
func (m *RecordingMailer) SendTest(_ context.Context, to string) error { return m.rec("Test", to) }

var _ Mailer = (*RecordingMailer)(nil)
