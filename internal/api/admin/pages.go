package admin

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/api/orgs"
	"github.com/JanWelker/wardend/internal/api/sso"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/db"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func fmtTime(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// ---- users ----

type userView struct {
	ID, Email, Name   string
	Created           string
	LastActive        string
	TwoFactor         bool
	Verified, Enabled bool
	HasPassword       bool
	Orgs, Ciphers     int
	Size              string
	AttachmentBytes   int64
	SSO               string // "issuer subject" of the linked SSO identity, "" when none
	KDF               string // type and parameters, read-only
	KDFBelowMinimum   bool   // stored settings are below what registration or a KDF change accepts now
}

// kdfLabel is the read-only KDF column of the users page.
func kdfLabel(k accounts.KDF) string {
	switch k.Type {
	case model.KDFPBKDF2:
		return fmt.Sprintf("PBKDF2, %d iterations", k.Iterations)
	case model.KDFArgon2id:
		mem, par := "?", "?"
		if k.Memory != nil {
			mem = fmt.Sprint(*k.Memory)
		}
		if k.Parallelism != nil {
			par = fmt.Sprint(*k.Parallelism)
		}
		return fmt.Sprintf("Argon2id, %d iterations, %s MiB, parallelism %s", k.Iterations, mem, par)
	}
	return fmt.Sprintf("unknown type %d", k.Type)
}

func (h *handler) userViews(r *http.Request) ([]userView, error) {
	ctx := r.Context()
	rows, err := h.d.Store.AdminListUsers(ctx)
	if err != nil {
		return nil, httpx.Internal(err)
	}
	links, err := h.d.Store.ListSSOIdentities(ctx)
	if err != nil {
		return nil, httpx.Internal(err)
	}
	out := make([]userView, 0, len(rows))
	for i := range rows {
		u := &rows[i]
		ssoID := ""
		if l := links[u.ID]; l != nil {
			ssoID = l.Issuer + " " + l.Subject
		}
		tf, err := h.d.Hooks.TwoFactor().Enabled(ctx, u.ID)
		if err != nil {
			return nil, httpx.Internal(err)
		}
		k := accounts.KDF{Type: u.KDFType, Iterations: u.KDFIterations, Memory: u.KDFMemory, Parallelism: u.KDFParallelism}
		out = append(out, userView{
			ID: u.ID, Email: u.Email, Name: u.Name, Created: fmtTime(&u.CreatedAt), LastActive: fmtTime(u.LastActive),
			TwoFactor: tf, Verified: h.d.EmailVerified(&model.User{VerifiedAt: u.VerifiedAt}),
			Enabled: u.Enabled, HasPassword: u.HasPassword, Orgs: u.Orgs, Ciphers: u.Ciphers,
			Size: humanSize(u.AttachmentBytes), AttachmentBytes: u.AttachmentBytes, SSO: ssoID,
			KDF: kdfLabel(k), KDFBelowMinimum: accounts.KDFBelowMinimum(h.d.Config, k),
		})
	}
	return out, nil
}

func (h *handler) usersJSON(w http.ResponseWriter, r *http.Request, _ *session) error {
	views, err := h.userViews(r)
	if err != nil {
		return err
	}
	type item struct {
		Object          string `json:"object"`
		ID              string `json:"id"`
		Email           string `json:"email"`
		Name            string `json:"name"`
		Created         string `json:"created"`
		LastActive      string `json:"lastActive"`
		TwoFactor       bool   `json:"twoFactorEnabled"`
		Verified        bool   `json:"emailVerified"`
		Enabled         bool   `json:"userEnabled"`
		Organizations   int    `json:"organizations"`
		Ciphers         int    `json:"ciphers"`
		AttachmentBytes int64  `json:"attachmentBytes"`
		SSOIdentifier   string `json:"ssoIdentifier"`
		KDF             string `json:"kdf"`
		BelowMinimum    bool   `json:"kdfBelowMinimum"`
	}
	out := make([]item, 0, len(views))
	for i := range views {
		v := &views[i]
		out = append(out, item{"user", v.ID, v.Email, v.Name, v.Created, v.LastActive, v.TwoFactor, v.Verified, v.Enabled,
			v.Orgs, v.Ciphers, v.AttachmentBytes, v.SSO, v.KDF, v.KDFBelowMinimum})
	}
	return httpx.JSON(w, out)
}

type usersPage struct {
	common
	Users       []userView
	Invitations []string
	SSOEnabled  bool
}

func (h *handler) usersPage(w http.ResponseWriter, r *http.Request, s *session) error {
	views, err := h.userViews(r)
	if err != nil {
		return err
	}
	inv, err := h.d.Store.AdminListInvitations(r.Context())
	if err != nil {
		return httpx.Internal(err)
	}
	return h.render(w, http.StatusOK, "users.html", usersPage{common: h.common(s, "Users", "users"), Users: views, Invitations: inv,
		SSOEnabled: h.d.Config.SSO.Enabled})
}

// userFromPath loads the user addressed by {id}.
func (h *handler) userFromPath(r *http.Request) (*model.User, error) {
	id := r.PathValue("id")
	if !uuidRe.MatchString(id) {
		return nil, httpx.NotFound("User not found.")
	}
	u, err := h.d.Store.GetUser(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, httpx.NotFound("User not found.")
	}
	if err != nil {
		return nil, httpx.Internal(err)
	}
	return u, nil
}

const usersBack = "/users/overview"

func (h *handler) deauth(w http.ResponseWriter, r *http.Request, s *session) error {
	u, err := h.userFromPath(r)
	if err != nil {
		return err
	}
	if err := h.deauthUser(r, u); err != nil {
		return err
	}
	h.audit(r, "deauth", u.ID)
	return h.result(w, s, http.StatusOK, "Deauthorized", "All sessions of "+u.Email+" were signed out.", usersBack)
}

func (h *handler) confirmSignOutAll(w http.ResponseWriter, _ *http.Request, s *session) error {
	return h.render(w, http.StatusOK, "confirm.html", confirmPage{
		common: h.common(s, "Sign out all users", ""),
		Message: "End every session of every user? Each user gets a new security stamp, as with Deauthorize: " +
			"access and refresh tokens, login-with-device requests and remembered two-step login devices stop working, " +
			"and everyone logs in again with their master password. Vault data is not changed.",
		Action: h.base + "/users/sign-out-all", Back: h.base + usersBack, Button: "Yes, sign out all users",
	})
}

// signOutAll is Deauthorize for every user at once (Store.RevokeAllSessions,
// the same revocation as accounts.SaveWithNewStamp), for an operator who
// suspects that sessions were obtained with a copy of the data directory or
// a backup. Tokens that are not bound to a security stamp end only with a
// new signing key (see docs/security-model.md).
func (h *handler) signOutAll(w http.ResponseWriter, r *http.Request, s *session) error {
	ctx := r.Context()
	ids, err := h.d.Store.RevokeAllSessions(ctx, h.d.Now())
	if err != nil {
		return httpx.Internal(err)
	}
	for _, id := range ids {
		h.d.Notifier.Logout(ctx, id, "")
	}
	h.audit(r, "sign_out_all", fmt.Sprintf("%d users", len(ids)))
	return h.result(w, s, http.StatusOK, "Signed out", fmt.Sprintf("All sessions of %d users were ended.", len(ids)), usersBack)
}

// unlinkSSO removes a user's SSO identity link (as vaultwarden's admin
// panel). The identity's next login is treated as a first one. Unlike
// vaultwarden, every session of the user ends at once (new security stamp,
// logout push): access tokens, refresh chains of any method and API key
// logins must not outlive the link they were obtained through.
func (h *handler) unlinkSSO(w http.ResponseWriter, r *http.Request, s *session) error {
	u, err := h.userFromPath(r)
	if err != nil {
		return err
	}
	ok, err := h.d.Store.UnlinkSSOIdentity(r.Context(), u.ID, h.d.Now())
	if err != nil {
		return httpx.Internal(err)
	}
	if !ok {
		return httpx.NotFound("The user has no SSO identity.")
	}
	h.audit(r, "unlink-sso", u.ID)
	if err := h.deauthUser(r, u); err != nil {
		return err
	}
	return h.result(w, s, http.StatusOK, "SSO unlinked", "The SSO identity of "+u.Email+" was unlinked.", usersBack)
}

// linkSSO binds an account to an identity of the configured provider, by
// the subject the operator enters (the provider's "sub" for that user). It
// is how accounts that existed before SSO move to it without
// WARDEND_SSO_SIGNUPS_MATCH_EMAIL: their next SSO login is the linked
// identity's and opens the existing vault.
//
// No session ends: a link adds a way in and takes none away, so nothing
// obtained before it was obtained through it (unlink, the reverse, ends
// every session because those obtained through the link must not outlive
// it). Under WARDEND_SSO_ONLY the password sessions already end at their
// next refresh. An account and a subject are linked at most once each: an
// account that has a link is unlinked first, a subject linked to another
// account is refused.
func (h *handler) linkSSO(w http.ResponseWriter, r *http.Request, s *session) error {
	const title = "Linking failed"
	if !h.d.Config.SSO.Enabled {
		return h.result(w, s, http.StatusBadRequest, title, "SSO is not enabled (WARDEND_SSO_ENABLED).", usersBack)
	}
	u, err := h.userFromPath(r)
	if err != nil {
		return err
	}
	// A pasted value often carries a line break or spaces around it; inside,
	// the subject is taken as it is.
	subject := strings.TrimSpace(r.PostFormValue("subject"))
	if !sso.ValidSubject(subject) {
		return h.result(w, s, http.StatusBadRequest, title,
			"That is not a valid subject: it must be 1 to 255 bytes without control characters.", usersBack)
	}
	issuer := h.d.Config.SSO.Authority
	ctx := r.Context()
	errLinked := errors.New("user linked")
	errTaken := errors.New("subject taken")
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if _, err := tx.GetSSOIdentityByUser(ctx, u.ID); err == nil {
			return errLinked
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if _, err := tx.GetSSOIdentity(ctx, issuer, subject); err == nil {
			return errTaken
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err := tx.LinkSSOIdentity(ctx, &model.SSOIdentity{UserID: u.ID, Issuer: issuer, Subject: subject, CreatedAt: h.d.Now()}); err != nil {
			return err
		}
		return tx.ForgetFormerSSOIdentity(ctx, u.ID)
	})
	switch {
	case errors.Is(err, errLinked):
		return h.result(w, s, http.StatusConflict, title, u.Email+" is already linked to an SSO identity; unlink it first.", usersBack)
	case errors.Is(err, errTaken), errors.Is(err, store.ErrConflict):
		return h.result(w, s, http.StatusConflict, title, "That subject is already linked to another account.", usersBack)
	case errors.Is(err, store.ErrNotFound):
		return httpx.NotFound("User not found.") // deleted meanwhile
	case err != nil:
		return httpx.Internal(err)
	}
	h.audit(r, "link-sso", u.ID)
	return h.result(w, s, http.StatusOK, "SSO linked",
		u.Email+" is linked to the subject "+subject+" of "+issuer+". Their next SSO login opens this account.", usersBack)
}

func (h *handler) deauthUser(r *http.Request, u *model.User) error {
	ctx := r.Context()
	if err := accounts.SaveWithNewStamp(ctx, h.d, u); err != nil {
		return accounts.SaveError(err)
	}
	h.d.Notifier.Logout(ctx, u.ID, "")
	return nil
}

func (h *handler) disable(w http.ResponseWriter, r *http.Request, s *session) error {
	u, err := h.userFromPath(r)
	if err != nil {
		return err
	}
	u.Enabled = false
	// The new stamp and revoked refresh tokens end the user's sessions now.
	if err := h.deauthUser(r, u); err != nil {
		return err
	}
	h.audit(r, "disable", u.ID)
	return h.result(w, s, http.StatusOK, "User disabled", u.Email+" can no longer log in.", usersBack)
}

func (h *handler) enable(w http.ResponseWriter, r *http.Request, s *session) error {
	u, err := h.userFromPath(r)
	if err != nil {
		return err
	}
	u.Enabled = true
	u.UpdatedAt = h.d.Now()
	if err := h.d.Store.UpdateUser(r.Context(), u); err != nil {
		return accounts.SaveError(err)
	}
	h.audit(r, "enable", u.ID)
	return h.result(w, s, http.StatusOK, "User enabled", u.Email+" can log in again.", usersBack)
}

func (h *handler) remove2FA(w http.ResponseWriter, r *http.Request, s *session) error {
	u, err := h.userFromPath(r)
	if err != nil {
		return err
	}
	n, err := h.d.Store.AdminRemoveTwoFactor(r.Context(), u.ID, h.d.Now())
	if err != nil {
		return httpx.Internal(err)
	}
	h.audit(r, "remove_2fa", u.ID)
	if n > 0 {
		// No IP address or device: the request is the operator's, not the user's.
		h.d.NotifySecurityNotice(r.Context(), u.Email, app.SecurityNotice{Event: app.SecurityTwoFactorAdmin, At: h.d.Now(), DeviceType: -1})
	}
	return h.result(w, s, http.StatusOK, "Two-step login removed",
		fmt.Sprintf("Removed %d provider(s) and the recovery code of %s.", n, u.Email), usersBack)
}

func (h *handler) confirmDeleteUser(w http.ResponseWriter, r *http.Request, s *session) error {
	u, err := h.userFromPath(r)
	if err != nil {
		return err
	}
	return h.confirm(w, s, "Delete user",
		"Delete "+u.Email+" with all of their vault items, sends and attachments? This cannot be undone.",
		"/users/"+u.ID+"/delete", usersBack)
}

func (h *handler) deleteUser(w http.ResponseWriter, r *http.Request, s *session) error {
	u, err := h.userFromPath(r)
	if err != nil {
		return err
	}
	// accounts.DeleteUser runs the before-delete hooks (attachment cleanup,
	// last-owner checks) in the deletion transaction.
	if err := accounts.DeleteUser(r.Context(), h.d, u); err != nil {
		var he *httpx.Error
		if errors.As(err, &he) && he.Status < 500 {
			return h.result(w, s, he.Status, "Cannot delete user", he.Message, usersBack)
		}
		return err
	}
	h.audit(r, "delete_user", u.ID)
	return h.result(w, s, http.StatusOK, "User deleted", u.Email+" was deleted.", usersBack)
}

type confirmPage struct {
	common
	Message, Action, Back string
	Button                string // label of the confirming button; "Yes, delete" when empty
}

func (h *handler) confirm(w http.ResponseWriter, s *session, title, msg, action, back string) error {
	return h.render(w, http.StatusOK, "confirm.html", confirmPage{
		common: h.common(s, title, ""), Message: msg, Action: h.base + action, Back: h.base + back,
	})
}

// ---- invitations ----

// sendInvite mails an admin invitation. The token is an invite JWT for the
// email with placeholder org and member ids.
func (h *handler) sendInvite(r *http.Request, email, userID string) error {
	d := h.d
	c := &auth.InviteClaims{Email: email, OrgID: app.AdminInviteID, MemberID: app.AdminInviteID}
	c.Subject = email
	tok, err := d.Auth.Sign(auth.KindInvite, c, d.Config.InvitationLifetime)
	if err != nil {
		return err
	}
	return d.Mailer.SendOrgInvite(r.Context(), app.OrgInvite{
		To: email, UserID: userID, OrgID: app.AdminInviteID, MemberID: app.AdminInviteID, OrgName: d.Config.InvitationOrgName, Token: tok,
	})
}

func (h *handler) invite(w http.ResponseWriter, r *http.Request, s *session) error {
	email := store.NormalizeEmail(r.PostFormValue("email"))
	if !accounts.ValidEmail(email) {
		return h.result(w, s, http.StatusBadRequest, "Invitation failed", "That is not a valid email address.", usersBack)
	}
	ctx := r.Context()
	if _, err := h.d.Store.GetUserByEmail(ctx, email); err == nil {
		return h.result(w, s, http.StatusConflict, "Invitation failed", "A user with that email already exists.", usersBack)
	} else if !errors.Is(err, store.ErrNotFound) {
		return httpx.Internal(err)
	}
	// The invitation row lets the address register even when signups are closed.
	if err := h.d.Store.AddInvitation(ctx, email); err != nil {
		return httpx.Internal(err)
	}
	h.audit(r, "invite", email)
	if !h.d.Config.MailEnabled() {
		return h.result(w, s, http.StatusOK, "Invitation created",
			"Mail is not enabled; "+email+" can register without an email being sent.", usersBack)
	}
	if err := h.sendInvite(r, email, ""); err != nil {
		h.d.Log.Error("admin invite mail failed", "err", httpx.LogErr(err))
		return h.result(w, s, http.StatusBadGateway, "Invitation created",
			"The invitation was saved but the email could not be sent; see the server log.", usersBack)
	}
	return h.result(w, s, http.StatusOK, "Invitation sent", "An invitation email was sent to "+email+".", usersBack)
}

func (h *handler) resendInvite(w http.ResponseWriter, r *http.Request, s *session) error {
	u, err := h.userFromPath(r)
	if err != nil {
		return err
	}
	if u.HasMasterPassword() {
		return h.result(w, s, http.StatusBadRequest, "Resend failed", "That user has already registered.", usersBack)
	}
	return h.mailInvite(w, r, s, u.Email, u.ID)
}

func (h *handler) mailInvite(w http.ResponseWriter, r *http.Request, s *session, email, userID string) error {
	if !h.d.Config.MailEnabled() {
		return h.result(w, s, http.StatusBadRequest, "Resend failed", "Mail is not enabled.", usersBack)
	}
	if err := h.sendInvite(r, email, userID); err != nil {
		h.d.Log.Error("admin invite mail failed", "err", httpx.LogErr(err))
		return h.result(w, s, http.StatusBadGateway, "Resend failed", "The email could not be sent; see the server log.", usersBack)
	}
	h.audit(r, "resend_invite", email)
	return h.result(w, s, http.StatusOK, "Invitation sent", "An invitation email was sent to "+email+".", usersBack)
}

func (h *handler) resendInvitation(w http.ResponseWriter, r *http.Request, s *session) error {
	email := store.NormalizeEmail(r.PostFormValue("email"))
	ok, err := h.d.Store.HasInvitation(r.Context(), email)
	if err != nil {
		return httpx.Internal(err)
	}
	if !ok {
		return h.result(w, s, http.StatusNotFound, "Resend failed", "No such invitation.", usersBack)
	}
	return h.mailInvite(w, r, s, email, "")
}

func (h *handler) revokeInvitation(w http.ResponseWriter, r *http.Request, s *session) error {
	email := store.NormalizeEmail(r.PostFormValue("email"))
	ok, err := h.d.Store.TakeInvitation(r.Context(), email)
	if err != nil {
		return httpx.Internal(err)
	}
	if !ok {
		return h.result(w, s, http.StatusNotFound, "Revoke failed", "No such invitation.", usersBack)
	}
	h.audit(r, "revoke_invitation", email)
	return h.result(w, s, http.StatusOK, "Invitation revoked", "The invitation for "+email+" was removed.", usersBack)
}

// ---- organizations ----

type orgView struct {
	store.AdminOrgRow
	Size string
}

type orgsPage struct {
	common
	Orgs []orgView
}

const orgsBack = "/organizations/overview"

func (h *handler) orgsPage(w http.ResponseWriter, r *http.Request, s *session) error {
	rows, err := h.d.Store.AdminListOrgs(r.Context())
	if err != nil {
		return httpx.Internal(err)
	}
	views := make([]orgView, 0, len(rows))
	for _, o := range rows {
		views = append(views, orgView{o, humanSize(o.AttachmentBytes)})
	}
	return h.render(w, http.StatusOK, "orgs.html", orgsPage{common: h.common(s, "Organizations", "orgs"), Orgs: views})
}

func (h *handler) orgFromPath(r *http.Request) (id, name string, err error) {
	id = r.PathValue("id")
	if !uuidRe.MatchString(id) {
		return "", "", httpx.NotFound("Organization not found.")
	}
	name, e := h.d.Store.AdminGetOrgName(r.Context(), id)
	if errors.Is(e, store.ErrNotFound) {
		return "", "", httpx.NotFound("Organization not found.")
	}
	if e != nil {
		return "", "", httpx.Internal(e)
	}
	return id, name, nil
}

type invitationsPage struct {
	common
	OrgName     string
	MailEnabled bool
	Invitations []orgs.PendingInvitation
}

// orgInvitations lists the organization's pending invitations with the link
// that accepts each one. Without mail this is how an invitation reaches its
// user: the operator copies the link and hands it over. Every view signs
// fresh tokens; a token only works for the invited account.
func (h *handler) orgInvitations(w http.ResponseWriter, r *http.Request, s *session) error {
	id, name, err := h.orgFromPath(r)
	if err != nil {
		return err
	}
	inv, err := orgs.PendingInvitations(r.Context(), h.d, id)
	if err != nil {
		return httpx.Internal(err)
	}
	return h.render(w, http.StatusOK, "invitations.html", invitationsPage{common: h.common(s, "Invitations", "orgs"),
		OrgName: name, MailEnabled: h.d.Config.MailEnabled(), Invitations: inv})
}

func (h *handler) confirmDeleteOrg(w http.ResponseWriter, r *http.Request, s *session) error {
	id, name, err := h.orgFromPath(r)
	if err != nil {
		return err
	}
	return h.confirm(w, s, "Delete organization",
		"Delete the organization \""+name+"\" with all of its items, collections and attachments? This cannot be undone.",
		"/organizations/"+id+"/delete", orgsBack)
}

func (h *handler) deleteOrg(w http.ResponseWriter, r *http.Request, s *session) error {
	id, name, err := h.orgFromPath(r)
	if err != nil {
		return err
	}
	// The one organization delete of the orgs module: rows in one
	// transaction, attachment files after the commit, members notified.
	err = orgs.DeleteOrganization(r.Context(), h.d, id, "")
	if errors.Is(err, store.ErrNotFound) {
		return httpx.NotFound("Organization not found.")
	}
	if err != nil {
		return httpx.Internal(err)
	}
	h.audit(r, "delete_org", id)
	return h.result(w, s, http.StatusOK, "Organization deleted", "The organization \""+name+"\" was deleted.", orgsBack)
}

// ---- mail test and backup ----

func (h *handler) testSMTP(w http.ResponseWriter, r *http.Request, s *session) error {
	email := store.NormalizeEmail(r.PostFormValue("email"))
	const back = "/diagnostics"
	if !accounts.ValidEmail(email) {
		return h.result(w, s, http.StatusBadRequest, "Test mail failed", "That is not a valid email address.", back)
	}
	if !h.d.Config.MailEnabled() {
		return h.result(w, s, http.StatusBadRequest, "Test mail failed", "Mail is not enabled.", back)
	}
	h.audit(r, "test_smtp", email)
	if err := h.d.Mailer.SendTest(r.Context(), email); err != nil {
		h.d.Log.Error("admin test mail failed", "err", httpx.LogErr(err))
		return h.result(w, s, http.StatusBadGateway, "Test mail failed", "Sending failed; see the server log for the reason.", back)
	}
	return h.result(w, s, http.StatusOK, "Test mail sent", "A test mail was sent to "+email+".", back)
}

func (h *handler) backupDB(w http.ResponseWriter, r *http.Request, s *session) error {
	const back = "/diagnostics"
	if h.d.Store.Dialect() == db.Postgres {
		return h.result(w, s, http.StatusNotImplemented, "Backup not available",
			"The database is PostgreSQL: back it up with pg_dump or with the backups of your PostgreSQL operator. "+
				"Also back up the data directory (signing keys, attachments, Send files).", back)
	}
	dir := filepath.Join(h.d.Config.DataDir, "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return httpx.Internal(err)
	}
	// Server-generated name; nothing from the request reaches the path.
	name := fmt.Sprintf("wardend-%s-%x.sqlite3", h.d.Now().UTC().Format("20060102T150405Z"), crypto.RandomBytes(4))
	path := filepath.Join(dir, name)
	if err := h.d.Store.AdminBackupTo(r.Context(), path); err != nil {
		_ = os.Remove(path)
		return httpx.Internal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = os.Remove(path)
		return httpx.Internal(err)
	}
	h.audit(r, "backup_db", name)
	msg := "Wrote backups/" + name + " in the data directory."
	if n := pruneBackups(dir, name, keepBackups); n > 0 {
		msg += fmt.Sprintf(" Deleted %d older backup(s): the newest %d are kept.", n, keepBackups)
	}
	return h.result(w, s, http.StatusOK, "Backup created", msg, back)
}

// keepBackups bounds the copies the backup button leaves in the data
// directory, which also holds the live database: without it every click
// adds a full copy until the volume is full. Deliberate difference from
// vaultwarden, which keeps every copy. Copy backups off the volume to keep
// more.
const keepBackups = 5

// pruneBackups deletes the oldest backups the button wrote (wardend-*.sqlite3)
// beyond keep, never the one just written (current) and never another file.
// It returns how many it deleted. Errors only leave files behind.
func pruneBackups(dir, current string, keep int) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	type backup struct {
		name string
		mod  time.Time
	}
	var old []backup
	for _, e := range entries {
		n := e.Name()
		if n == current || !e.Type().IsRegular() || !strings.HasPrefix(n, "wardend-") || !strings.HasSuffix(n, ".sqlite3") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		old = append(old, backup{n, info.ModTime()})
	}
	// Newest first: by modification time, then by name (it starts with the time).
	sort.Slice(old, func(i, j int) bool {
		if !old[i].mod.Equal(old[j].mod) {
			return old[i].mod.After(old[j].mod)
		}
		return old[i].name > old[j].name
	})
	deleted := 0
	for i := keep - 1; i < len(old); i++ { // the current backup takes one of the keep places
		if os.Remove(filepath.Join(dir, old[i].name)) == nil {
			deleted++
		}
	}
	return deleted
}
