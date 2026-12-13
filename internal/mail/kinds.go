package mail

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/model"
)

var _ app.Mailer = (*Mailer)(nil)

const ignoreIfNotYou = "If you did not expect this message, you can ignore it."

// link builds baseURL + "/#/" + route + "?" + encoded query. Tokens travel in
// the fragment route's query (as the web vault expects), never in the path
// the server sees.
func (m *Mailer) link(route string, q url.Values) string {
	u := m.s.baseURL() + "/#/" + route
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return u
}

func fmtTime(t time.Time) string { return t.UTC().Format("Monday, January 2, 2006 at 15:04:05 UTC") }

func deviceDetails(ip string, at time.Time, name string, typ int) []detail {
	d := []detail{{"Date:", fmtTime(at)}, {"IP address:", cleanText(ip)}}
	if name != "" || typ >= 0 {
		d = append(d, detail{"Device name:", cleanText(name)}, detail{"Device type:", model.DeviceTypeName(typ)})
	}
	return d
}

func (m *Mailer) SendWelcome(_ context.Context, to string) error {
	return m.enqueue("Welcome", to, content{
		Subject: "Welcome to " + product, Title: "Welcome",
		Paras:       []string{"Your account has been created. You can now sign in to the web vault."},
		ActionLabel: "Open the web vault", ActionURL: m.s.baseURL(),
	})
}

func (m *Mailer) SendWelcomeMustVerify(_ context.Context, to, userID, token string) error {
	return m.enqueue("WelcomeMustVerify", to, content{
		Subject: "Welcome to " + product + ": verify your email", Title: "Welcome",
		Paras:       []string{"Your account has been created. Please verify your email address to finish setting it up."},
		ActionLabel: "Verify email address", ActionURL: m.link("verify-email/", url.Values{"userId": {userID}, "token": {token}}),
		Footer: ignoreIfNotYou,
	})
}

func (m *Mailer) SendVerifyEmail(_ context.Context, to, userID, token string) error {
	return m.enqueue("VerifyEmail", to, content{
		Subject: "Verify your email address", Title: "Verify your email address",
		Paras:       []string{"Use the button below to verify the email address of your account."},
		ActionLabel: "Verify email address", ActionURL: m.link("verify-email/", url.Values{"userId": {userID}, "token": {token}}),
		Footer: ignoreIfNotYou,
	})
}

func (m *Mailer) SendRegisterVerifyEmail(_ context.Context, to, token string) error {
	return m.enqueue("RegisterVerifyEmail", to, content{
		Subject: "Verify your email to create an account", Title: "Finish creating your account",
		Paras:       []string{"Use the button below to verify this email address and continue creating your account."},
		ActionLabel: "Continue", ActionURL: m.link("finish-signup/", url.Values{"email": {to}, "token": {token}, "fromEmail": {"true"}}),
		Footer: ignoreIfNotYou,
	})
}

func (m *Mailer) SendPasswordHint(_ context.Context, to string, hint *string) error {
	c := content{Subject: "Your master password hint", Title: "Master password hint", ActionLabel: "Open the web vault", ActionURL: m.s.baseURL()}
	if hint != nil && *hint != "" {
		c.Paras = []string{"Someone, hopefully you, asked for the hint of your master password. The hint is:"}
		c.Details = []detail{{"Hint:", cleanText(*hint)}}
	} else {
		c.Paras = []string{"Someone, hopefully you, asked for the hint of your master password, but none is set for this account."}
	}
	c.Footer = ignoreIfNotYou
	return m.enqueue("PasswordHint", to, c)
}

func (m *Mailer) SendDeleteAccount(_ context.Context, to, userID, token string) error {
	return m.enqueue("DeleteAccount", to, content{
		Subject: "Confirm account deletion", Title: "Delete your account",
		Paras:       []string{"Use the button below to permanently delete your account and all its data."},
		ActionLabel: "Delete account", ActionURL: m.link("verify-recover-delete", url.Values{"userId": {userID}, "token": {token}, "email": {to}}),
		Footer: "If you did not request this, do not click the link; your account stays as it is.",
	})
}

func (m *Mailer) SendChangeEmail(_ context.Context, to, token string) error {
	return m.enqueue("ChangeEmail", to, content{
		Subject: "Your email change code", Title: "Confirm your new email address",
		Paras: []string{"Enter this code in the web vault to confirm that this address should become your account email."},
		Code:  token, Footer: ignoreIfNotYou,
	})
}

func (m *Mailer) SendChangeEmailExisting(_ context.Context, to, acting string) error {
	return m.enqueue("ChangeEmailExisting", to, content{
		Subject: "Email change requested", Title: "Someone tried to use your address",
		Paras:  []string{"A " + product + " user asked to change their account email to this address, which already belongs to an account here (requested by " + cleanText(acting) + "). Nothing was changed."},
		Footer: ignoreIfNotYou,
	})
}

func (m *Mailer) SendNewDeviceLoggedIn(_ context.Context, to, ip string, at time.Time, name string, typ int) error {
	return m.enqueue("NewDeviceLoggedIn", to, content{
		Subject: "New device logged in", Title: "New device logged in",
		Paras:       []string{"Your account was just signed in to from a device we have not seen before."},
		Details:     deviceDetails(ip, at, name, typ),
		Footer:      "If this was not you, change your master password and deauthorize your sessions in the web vault under Settings, My account.",
		ActionLabel: "Open the web vault", ActionURL: m.s.baseURL(),
	})
}

func (m *Mailer) SendAuthRequestLogin(_ context.Context, to, ip string, at time.Time, name string, typ int, approver string, approverType int) error {
	details := deviceDetails(ip, at, name, typ)
	if approver != "" || approverType >= 0 {
		details = append(details, detail{"Approved by:", cleanText(approver) + " (" + model.DeviceTypeName(approverType) + ")"})
	}
	return m.enqueue("AuthRequestLogin", to, content{
		Subject: "A device was approved to log in", Title: "Device logged in with approval",
		Paras: []string{"A device logged in to your account without the master password, after another of your " +
			"logged-in devices approved its login request (log in with device)."},
		Details: details,
		Footer: "If you did not approve this, someone may be using one of your sessions. Change your master password " +
			"and deauthorize your sessions in the web vault under Settings, My account.",
		ActionLabel: "Open the web vault", ActionURL: m.s.baseURL(),
	})
}

func (m *Mailer) SendTwoFactorEmail(_ context.Context, to, token string) error {
	return m.enqueue("TwoFactorEmail", to, content{
		Subject: "Your login verification code", Title: "Login verification code",
		Paras: []string{"Enter this code to finish signing in."},
		Code:  token, Footer: "If you did not try to sign in, someone may know your master password. Change it now.",
	})
}

func (m *Mailer) SendIncompleteTwoFactorLogin(_ context.Context, to, ip string, at time.Time, name string, typ int) error {
	return m.enqueue("IncompleteTwoFactorLogin", to, content{
		Subject: "Sign-in attempt without two-step login", Title: "Incomplete sign-in attempt",
		Paras:   []string{"Someone entered your correct master password but did not complete two-step login."},
		Details: deviceDetails(ip, at, name, typ),
		Footer:  "If this was not you, change your master password.",
	})
}

func (m *Mailer) SendLoginLockout(_ context.Context, to, ip string, at, until time.Time, name string, typ int) error {
	paused := "Signing in with the master password on a new device is paused until " + fmtTime(until) +
		". Devices that signed in to your account before are not affected."
	if typ >= 0 {
		paused = "Signing in with the master password on this device is paused until " + fmtTime(until) +
			". Your other devices are not affected."
	}
	return m.enqueue("LoginLockout", to, content{
		Subject: "Sign-in paused after failed attempts", Title: "Sign-in paused",
		Paras: []string{
			"Someone tried to sign in to your account with a wrong master password several times.",
			paused + " Further failures make the pauses longer, up to a limit; a successful sign-in ends them.",
		},
		Details: deviceDetails(ip, at, name, typ),
		Footer:  "If this was not you, no action is needed as long as your master password is strong and not used elsewhere. If it might be known to someone, change it.",
	})
}

func (m *Mailer) SendTwoFactorLockout(_ context.Context, to, ip string, at, until time.Time) error {
	return m.enqueue("TwoFactorLockout", to, content{
		Subject: "Two-step login locked after failed attempts", Title: "Two-step login locked",
		Paras: []string{
			"Someone entered your correct master password and then failed two-step login several times.",
			"Two-step login for your account is paused until " + fmtTime(until) + ". A recovery code still works.",
		},
		Details: deviceDetails(ip, at, "", -1),
		Footer:  "If this was not you, someone knows your master password. Change it now.",
	})
}

func (m *Mailer) SendRecoverTwoFactor(_ context.Context, to, ip string, at time.Time) error {
	return m.enqueue("RecoverTwoFactor", to, content{
		Subject: "Two-step login was disabled with a recovery code", Title: "Recovery code used",
		Paras:   []string{"A recovery code was used to turn off two-step login on your account."},
		Details: deviceDetails(ip, at, "", -1),
		Footer:  "If this was not you, secure your account immediately.",
	})
}

func (m *Mailer) SendProtectedActionToken(_ context.Context, to, token string) error {
	return m.enqueue("ProtectedActionToken", to, content{
		Subject: "Your verification code", Title: "Verification code",
		Paras: []string{"Enter this code in the web vault to confirm the action you started."},
		Code:  token, Footer: ignoreIfNotYou,
	})
}

func (m *Mailer) SendOrgInvite(_ context.Context, inv app.OrgInvite) error {
	if inv.OrgID == app.AdminInviteID || inv.MemberID == app.AdminInviteID {
		// An admin invitation: the invitation row lets the address register
		// even with signups closed, so the mail just points at the signup
		// page (an accept-organization link would fail for a fake org).
		return m.enqueue("OrgInvite", inv.To, content{
			Subject: "You are invited to " + product, Title: "You have been invited",
			Paras:       []string{"An administrator invited you to create an account on " + m.s.baseURL() + "."},
			ActionLabel: "Create account", ActionURL: m.link("signup", url.Values{"email": {inv.To}}),
			Footer: ignoreIfNotYou,
		})
	}
	q := url.Values{
		"email": {inv.To}, "organizationName": {inv.OrgName}, "organizationId": {inv.OrgID},
		"organizationUserId": {inv.MemberID}, "token": {inv.Token},
		"initOrganization": {"false"}, "orgUserHasExistingUser": {fmt.Sprint(inv.ExistingUser)},
	}
	return m.enqueue("OrgInvite", inv.To, content{
		Subject: "Invitation to join " + cleanText(inv.OrgName), Title: "You have been invited",
		Paras:       []string{"You have been invited to join the organization " + cleanText(inv.OrgName) + "."},
		ActionLabel: "Join organization", ActionURL: m.link("accept-organization/", q),
		Footer: "If you do not want to join, you can ignore this message.",
	})
}

func (m *Mailer) SendOrgInviteAccepted(_ context.Context, to, newUser, org string) error {
	return m.enqueue("OrgInviteAccepted", to, content{
		Subject: "Invitation accepted", Title: "Invitation accepted",
		Paras:       []string{cleanText(newUser) + " accepted the invitation to " + cleanText(org) + ". Confirm the member in the web vault to give them access."},
		ActionLabel: "Open the web vault", ActionURL: m.s.baseURL(),
	})
}

func (m *Mailer) SendOrgInviteConfirmed(_ context.Context, to, org string) error {
	return m.enqueue("OrgInviteConfirmed", to, content{
		Subject: "You have joined " + cleanText(org), Title: "Membership confirmed",
		Paras:       []string{"You are now a confirmed member of " + cleanText(org) + "."},
		ActionLabel: "Open the web vault", ActionURL: m.s.baseURL(),
	})
}

func (m *Mailer) SendTwoFactorRemovedFromOrg(_ context.Context, to, org string) error {
	return m.enqueue("TwoFactorRemovedFromOrg", to, content{
		Subject: "Removed from " + cleanText(org), Title: "Removed from an organization",
		Paras: []string{"You were removed from " + cleanText(org) + " because two-step login is required there and is not enabled on your account. Turn it on and ask an admin to invite you again."},
	})
}

func (m *Mailer) SendSingleOrgRemovedFromOrg(_ context.Context, to, org string) error {
	return m.enqueue("SingleOrgRemovedFromOrg", to, content{
		Subject: "Removed from " + cleanText(org), Title: "Removed from an organization",
		Paras: []string{"You were removed from " + cleanText(org) + " because another organization requires that its members belong to no other organization."},
	})
}

func (m *Mailer) SendAdminResetPassword(_ context.Context, to, userName, org string, resetPassword, resetTwoFactor bool) error {
	who := cleanText(org) + " reset "
	subject, title := "Your master password was reset", "Master password reset"
	var paras []string
	switch {
	case resetPassword && resetTwoFactor:
		subject, title = "Your master password and two-step login were reset", "Account recovery"
		paras = []string{"An administrator of " + who + "the master password and removed two-step login from the account for " + cleanText(userName) + ". Sign in with the new password you were given, change it in your account settings and set up two-step login again."}
	case resetTwoFactor:
		subject, title = "Your two-step login was reset", "Two-step login reset"
		paras = []string{"An administrator of " + who + "two-step login: it was removed from the account for " + cleanText(userName) + ". Sign in with your master password and set up two-step login again in your account settings."}
	default:
		paras = []string{"An administrator of " + who + "the master password of the account for " + cleanText(userName) + ". Sign in with the new password you were given and change it in your account settings."}
	}
	return m.enqueue("AdminResetPassword", to, content{
		Subject: subject, Title: title, Paras: paras,
		ActionLabel: "Account settings", ActionURL: m.link("settings/account", nil),
	})
}

func (m *Mailer) SendEmergencyInvite(_ context.Context, to, _, emergencyID, grantorName, grantorEmail, token string) error {
	q := url.Values{"id": {emergencyID}, "name": {grantorName}, "email": {to}, "token": {token}}
	return m.enqueue("EmergencyInvite", to, content{
		Subject: "Emergency access invitation", Title: "Emergency access invitation",
		Paras:       []string{cleanText(grantorName) + " (" + cleanText(grantorEmail) + ") named you as an emergency contact. Accept to be able to request access to their vault later."},
		ActionLabel: "Accept invitation", ActionURL: m.link("accept-emergency/", q), Footer: ignoreIfNotYou,
	})
}

func (m *Mailer) SendEmergencyInviteAccepted(_ context.Context, to, grantee string) error {
	return m.enqueue("EmergencyInviteAccepted", to, content{
		Subject: "Emergency contact accepted", Title: "Emergency contact accepted",
		Paras:       []string{cleanText(grantee) + " accepted your emergency access invitation. Confirm them in the web vault to complete the setup."},
		ActionLabel: "Open the web vault", ActionURL: m.s.baseURL(),
	})
}

func (m *Mailer) SendEmergencyInviteConfirmed(_ context.Context, to, grantor string) error {
	return m.enqueue("EmergencyInviteConfirmed", to, content{
		Subject: "Emergency access confirmed", Title: "Emergency access confirmed",
		Paras:       []string{cleanText(grantor) + " confirmed you as an emergency contact. You can request access from the web vault."},
		ActionLabel: "Open the web vault", ActionURL: m.s.baseURL(),
	})
}

func (m *Mailer) SendEmergencyRecoveryInitiated(_ context.Context, to, grantee, typ string, waitDays int) error {
	return m.enqueue("EmergencyRecoveryInitiated", to, content{
		Subject: "Emergency access requested", Title: "Emergency access requested",
		Paras: []string{cleanText(grantee) + " requested emergency access (" + cleanText(typ) + ") to your account. Approve or reject the request in the web vault.",
			fmt.Sprintf("If you do nothing, the request is approved automatically after %d day(s).", waitDays)},
		ActionLabel: "Open the web vault", ActionURL: m.s.baseURL(),
	})
}

func (m *Mailer) SendEmergencyRecoveryApproved(_ context.Context, to, grantor string) error {
	return m.enqueue("EmergencyRecoveryApproved", to, content{
		Subject: "Emergency access approved", Title: "Emergency access approved",
		Paras:       []string{cleanText(grantor) + " approved your emergency access request. You can now use it from the web vault."},
		ActionLabel: "Open the web vault", ActionURL: m.s.baseURL(),
	})
}

func (m *Mailer) SendEmergencyRecoveryRejected(_ context.Context, to, grantor string) error {
	return m.enqueue("EmergencyRecoveryRejected", to, content{
		Subject: "Emergency access rejected", Title: "Emergency access rejected",
		Paras: []string{cleanText(grantor) + " rejected your emergency access request."},
	})
}

func (m *Mailer) SendEmergencyRecoveryReminder(_ context.Context, to, grantee, typ string, daysLeft int) error {
	return m.enqueue("EmergencyRecoveryReminder", to, content{
		Subject: "Emergency access request pending", Title: "Emergency access request pending",
		Paras: []string{cleanText(grantee) + " requested emergency access (" + cleanText(typ) + ") to your account.",
			fmt.Sprintf("The request is approved automatically in %d day(s) unless you reject it in the web vault.", daysLeft)},
		ActionLabel: "Open the web vault", ActionURL: m.s.baseURL(),
	})
}

func (m *Mailer) SendEmergencyRecoveryTimedOut(_ context.Context, to, grantee, typ string) error {
	return m.enqueue("EmergencyRecoveryTimedOut", to, content{
		Subject: "Emergency access granted", Title: "Emergency access granted",
		Paras: []string{"The waiting time ended and " + cleanText(grantee) + " now has emergency access (" + cleanText(typ) + ") to your account."},
	})
}

// SendEmergencyAccessNotice tells the grantor about a step of an emergency
// access grant. The mails all say what happened, what it can lead to and
// what to do when it was not the grantor: delete the contact and change the
// master password (which also ends every session).
func (m *Mailer) SendEmergencyAccessNotice(_ context.Context, to string, n app.EmergencyNotice) error {
	who := cleanText(n.Contact)
	typ := cleanText(n.AccessType)
	notYou := "If this was not you, someone may be using your account: delete this emergency contact in the web vault " +
		"(Settings, Emergency access) and change your master password, which also signs out every session."
	var subject string
	var paras []string
	when := ""
	if !n.ActiveFrom.IsZero() {
		when = " It cannot be used before " + fmtTime(n.ActiveFrom) + "."
	}
	switch n.Event {
	case app.EmergencyNoticeInvited:
		subject = "Emergency contact added"
		paras = []string{fmt.Sprintf("%s was invited as an emergency contact for your account (%s, wait time %d day(s)).", who, typ, n.WaitDays), notYou}
	case app.EmergencyNoticeChanged:
		subject = "Emergency contact changed"
		paras = []string{fmt.Sprintf("The emergency access of %s to your account was changed to %s with a wait time of %d day(s).%s", who, typ, n.WaitDays, when), notYou}
	case app.EmergencyNoticeConfirmed:
		subject = "Emergency contact confirmed"
		paras = []string{fmt.Sprintf("%s was confirmed as an emergency contact for your account (%s, wait time %d day(s)) and can now request access.%s", who, typ, n.WaitDays, when), notYou}
	case app.EmergencyNoticeApproved:
		subject = "Emergency access approved"
		paras = []string{fmt.Sprintf("The emergency access request of %s (%s) to your account was approved.", who, typ), notYou}
	case app.EmergencyNoticeTakeover:
		subject = "Emergency takeover started"
		paras = []string{fmt.Sprintf("%s started an emergency takeover of your account and can now set a new master password.", who),
			"If you did not expect this, reject the request in the web vault at once."}
	case app.EmergencyNoticePasswordReset:
		subject = "Master password reset by emergency contact"
		paras = []string{fmt.Sprintf("%s set a new master password for your account through emergency access. Two-step login was removed and every session ended.", who)}
	case app.EmergencyNoticeCancelled:
		subject = "Emergency access request cancelled"
		paras = []string{fmt.Sprintf("The emergency access request of %s (%s) was cancelled because your master password or sessions changed. %s can request access again.", who, typ, who)}
	case app.EmergencyNoticeUnconfirmed:
		subject = "Emergency contact needs confirming again"
		paras = []string{fmt.Sprintf("%s was confirmed as an emergency contact only recently, and your master password or sessions changed since. The confirmation was undone; confirm the contact again in the web vault if you want to keep it.", who)}
	default:
		return fmt.Errorf("unknown emergency notice %q", n.Event)
	}
	return m.enqueue("EmergencyAccessNotice", to, content{
		Subject: subject, Title: subject, Paras: paras,
		ActionLabel: "Open the web vault", ActionURL: m.link("settings/emergency-access", nil),
	})
}

func (m *Mailer) SendSendOTP(_ context.Context, to, code string) error {
	return m.enqueue("SendOTP", to, content{
		Subject: "Your verification code", Title: "Verification code",
		Paras: []string{"Enter this code to view the shared item."},
		Code:  code, Footer: ignoreIfNotYou,
	})
}

// SendTest delivers synchronously and returns the SMTP error, for the admin
// "send test mail" button. It is the only Send* method that reports delivery.
func (m *Mailer) SendTest(ctx context.Context, to string) error {
	return m.sendNow(ctx, to, content{
		Subject: product + " test mail", Title: "Test mail",
		Paras: []string{"If you can read this, outgoing mail from " + strings.TrimPrefix(strings.TrimPrefix(m.s.baseURL(), "https://"), "http://") + " works."},
	})
}

// securityChanges is the fixed text of every SecurityNotice event: subject,
// then what happened. The texts name no value (no new address, code or key).
var securityChanges = map[string][2]string{
	app.SecurityPasswordChanged:   {"Your master password was changed", "The master password of your account was changed. Every other session was signed out."},
	app.SecurityKDFChanged:        {"Your encryption settings were changed", "The key derivation (KDF) settings and the master password of your account were changed. Every other session was signed out."},
	app.SecurityEmailChanged:      {"Your account email address was changed", "The email address of your account was changed. This address is no longer the one of the account and gets no further mail about it. Every other session was signed out."},
	app.SecurityKeysRotated:       {"Your account encryption key was rotated", "The encryption key of your account was rotated and your vault was re-encrypted. Every other session was signed out and the personal API key stopped working."},
	app.SecurityTwoFactorEnabled:  {"Two-step login was turned on", "Two-step login was turned on for your account: a first method was set up."},
	app.SecurityTwoFactorAdded:    {"A two-step login method was added", "A two-step login method was added to or changed on your account."},
	app.SecurityTwoFactorRemoved:  {"A two-step login method was removed", "A two-step login method was removed from your account. Devices that were remembered for two-step login must use a second factor again."},
	app.SecurityTwoFactorDisabled: {"Two-step login was turned off", "The last two-step login method was removed from your account, so two-step login is off. Devices that were remembered for two-step login are forgotten."},
	app.SecurityTwoFactorAdmin:    {"Two-step login was removed by an administrator", "A server administrator removed two-step login and the recovery code from your account. Sign in with your master password and set up two-step login again."},
	app.SecurityPasskeyAdded:      {"A passkey was added", "A passkey that can be used to log in was added to your account."},
	app.SecurityPasskeyRemoved:    {"A passkey was removed", "A passkey was removed from your account."},
	app.SecurityRecoveryCode:      {"Your two-step login recovery code was viewed", "The recovery code for two-step login was viewed. Viewing it creates a new code and the previous one stopped working."},
	app.SecurityAPIKey:            {"Your personal API key was changed", "A new personal API key was created (viewing or rotating the key creates a new one). The previous key stopped working."},
	app.SecuritySessions:          {"Your sessions were deauthorized", "Every session of your account was ended. All devices must sign in again."},
}

func (m *Mailer) SendSecurityChange(_ context.Context, to string, n app.SecurityNotice) error {
	txt, ok := securityChanges[n.Event]
	if !ok {
		return fmt.Errorf("unknown security notice event %q", n.Event)
	}
	details := []detail{{"Date:", fmtTime(n.At)}}
	if n.IP != "" {
		details = append(details, detail{"IP address:", cleanText(n.IP)})
	}
	if n.DeviceName != "" || n.DeviceType >= 0 {
		details = append(details, detail{"Device name:", cleanText(n.DeviceName)}, detail{"Device type:", model.DeviceTypeName(n.DeviceType)})
	}
	return m.enqueue("SecurityChange", to, content{
		Subject: txt[0], Title: txt[0],
		Paras:   []string{txt[1]},
		Details: details,
		Footer: "If this was not you, someone may have access to your account. Change your master password, deauthorize " +
			"your sessions in the web vault under Settings, My account, and contact your administrator.",
	})
}
