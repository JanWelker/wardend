package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sync"

	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Hooks are the cross-module extension points. A module installs its
// implementation from its Register function (d.Hooks.SetTwoFactor(...));
// callers use the getters at request time. Every hook has a safe default, so
// the server works before the providing module exists. Each single-provider
// hook can be set once; a second Set panics at startup.
type Hooks struct {
	mu sync.RWMutex

	twoFactor    TwoFactor
	profileOrgs  ProfileOrgs
	policies     Policies
	authRequests AuthRequests
	protected    ProtectedActionVerifier
	ssoSessions  SSOSessions

	registrationAllowed []func(ctx context.Context, email string, emailVerified bool) (bool, error)
	afterRegister       []func(ctx context.Context, u *model.User, info RegistrationInfo) error
	beforeUserDelete    []func(ctx context.Context, tx *store.Store, u *model.User) error
	userDeleteCleanup   []func(ctx context.Context, tx *store.Store, u *model.User) (*Removal, error)
	afterEmailChange    []func(ctx context.Context, u *model.User, oldEmail string) error

	grants       map[string]GrantHandler
	syncSections map[string]SyncSection
	events       EventLogger
}

// NewHooks returns hooks with all defaults installed.
func NewHooks() *Hooks {
	return &Hooks{
		twoFactor:    NoTwoFactor{},
		profileOrgs:  NoProfileOrgs{},
		policies:     NoPolicies{},
		authRequests: NoAuthRequests{},
		protected:    NoProtectedAction{},
		ssoSessions:  NoSSOSessions{},
		events:       NoEvents{},
	}
}

type defaultMarker interface{ isDefault() }

func setOnce[T any](h *Hooks, dst *T, v T, name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, isDef := any(*dst).(defaultMarker); !isDef {
		panic(fmt.Sprintf("app: %s hook installed twice", name))
	}
	*dst = v
}

// ---- Two-factor ----

// TwoFactorLogin is the input of the 2FA step of a password login.
type TwoFactorLogin struct {
	User             *model.User
	Device           *model.Device
	DeviceIsNew      bool
	Provider         *int   // two_factor_provider, nil when not sent
	Token            string // two_factor_token, "" when not sent
	Remember         bool   // two_factor_remember == 1
	ClientID         string
	DeviceIdentifier string
	IP               netip.Addr
}

// TwoFactorResult is the outcome of a successful 2FA step.
type TwoFactorResult struct {
	// RememberToken, when set, is returned to the client as TwoFactorToken.
	// identity.CompleteLogin stores its hash on the device (a new device is
	// only written there), so providers must not store it themselves. On a
	// later login the provider compares Device.TwoFactorRemember with
	// crypto.TokenMatchesHash.
	RememberToken string
}

// TwoFactorRequiredError asks the client for a second factor. Identity
// renders it as {"error":"invalid_grant","error_description":"Two factor
// required.","TwoFactorProviders":[...],"TwoFactorProviders2":{...},
// "MasterPasswordPolicy":...}.
type TwoFactorRequiredError struct {
	Providers  []int
	Providers2 map[string]any // provider id (as string) -> provider data or nil
}

func (e *TwoFactorRequiredError) Error() string { return "two factor required" }

// TwoFactor is implemented by the twofactor module.
type TwoFactor interface {
	// Login runs after the password (or auth request) was verified and the
	// device row exists. It returns:
	//   - (result, nil) when no 2FA is configured or the token is valid;
	//   - (_, *TwoFactorRequiredError) when a token is missing, the provider
	//     is unknown or a remember token is invalid;
	//   - (_, *httpx.Error) for an invalid token, e.g.
	//     httpx.IdentityError(400, "invalid_grant", "Two-step token is invalid. Try again.").
	// It must apply its own rate limit (Deps.Limits.TwoFactor) and is where
	// the "require 2FA" org policy is enforced for users without 2FA.
	Login(ctx context.Context, in TwoFactorLogin) (TwoFactorResult, error)
	// Enabled reports whether the user has any enabled 2FA provider
	// (profile twoFactorEnabled).
	Enabled(ctx context.Context, userID string) (bool, error)
}

// NoTwoFactor is the default: nobody has 2FA.
type NoTwoFactor struct{}

func (NoTwoFactor) isDefault() {}
func (NoTwoFactor) Login(context.Context, TwoFactorLogin) (TwoFactorResult, error) {
	return TwoFactorResult{}, nil
}
func (NoTwoFactor) Enabled(context.Context, string) (bool, error) { return false, nil }

// SetTwoFactor installs the 2FA provider.
func (h *Hooks) SetTwoFactor(t TwoFactor) { setOnce(h, &h.twoFactor, t, "TwoFactor") }

// TwoFactor returns the 2FA provider.
func (h *Hooks) TwoFactor() TwoFactor { h.mu.RLock(); defer h.mu.RUnlock(); return h.twoFactor }

// ---- Profile organizations ----

// ProfileOrgs is implemented by the orgs module.
type ProfileOrgs interface {
	// ProfileOrganizations returns the "organizations" array of the profile
	// (and sync) response: one JSON-serialisable object per confirmed
	// membership. Must return a non-nil slice.
	ProfileOrganizations(ctx context.Context, userID string) ([]any, error)
}

// NoProfileOrgs is the default: no organizations.
type NoProfileOrgs struct{}

func (NoProfileOrgs) isDefault() {}
func (NoProfileOrgs) ProfileOrganizations(context.Context, string) ([]any, error) {
	return []any{}, nil
}

// SetProfileOrgs installs the provider.
func (h *Hooks) SetProfileOrgs(p ProfileOrgs) { setOnce(h, &h.profileOrgs, p, "ProfileOrgs") }

// ProfileOrgs returns the provider.
func (h *Hooks) ProfileOrgs() ProfileOrgs { h.mu.RLock(); defer h.mu.RUnlock(); return h.profileOrgs }

// ---- Organization policies ----

// PolicyType values as used by clients.
type PolicyType int

const (
	PolicyTwoFactorAuthentication    PolicyType = 0
	PolicyMasterPassword             PolicyType = 1
	PolicyPasswordGenerator          PolicyType = 2
	PolicySingleOrg                  PolicyType = 3
	PolicyRequireSSO                 PolicyType = 4
	PolicyPersonalOwnership          PolicyType = 5 // "remove individual vault"
	PolicyDisableSend                PolicyType = 6
	PolicySendOptions                PolicyType = 7
	PolicyResetPassword              PolicyType = 8
	PolicyMaximumVaultTimeout        PolicyType = 9
	PolicyDisablePersonalVaultExport PolicyType = 10
	PolicyActivateAutofill           PolicyType = 11
	PolicyAutomaticAppLogIn          PolicyType = 12
	PolicyFreeFamiliesSponsorship    PolicyType = 13
	PolicyRemoveUnlockWithPin        PolicyType = 14
	PolicyRestrictedItemTypes        PolicyType = 15
)

// Policies is implemented by the orgs module.
type Policies interface {
	// Applies reports whether an enabled policy of type t applies to the user
	// in any organization, honouring upstream's exemptions (owners/admins are
	// exempt from most policies).
	Applies(ctx context.Context, userID string, t PolicyType) (bool, error)
	// PolicyData returns the data (JSON) of every enabled policy of type t
	// that applies to the user, e.g. SendOptions.
	PolicyData(ctx context.Context, userID string, t PolicyType) ([]string, error)
	// MasterPasswordPolicy returns the "MasterPasswordPolicy" object of the
	// login response and verify-password response: the strictest combination
	// of applicable master password policies, always with
	// "object":"masterPasswordPolicy".
	MasterPasswordPolicy(ctx context.Context, userID string) (map[string]any, error)
	// EnforceTwoFactorPolicy revokes the memberships the "require two-step
	// login" policy no longer allows for a user without 2FA: confirmed
	// memberships below Admin, and with acceptedToo (the user removed their
	// last provider) accepted ones too; it mails the user and logs
	// OrganizationUserRevokedTwoFactorNonCompliance. The twofactor module
	// calls it after a login without 2FA and after disabling a provider.
	EnforceTwoFactorPolicy(ctx context.Context, userID, actingUserID string, acceptedToo bool, deviceType int, ip netip.Addr) error
}

// NoPolicies is the default: no policy applies.
type NoPolicies struct{}

func (NoPolicies) isDefault()                                                {}
func (NoPolicies) Applies(context.Context, string, PolicyType) (bool, error) { return false, nil }
func (NoPolicies) PolicyData(context.Context, string, PolicyType) ([]string, error) {
	return nil, nil
}
func (NoPolicies) MasterPasswordPolicy(context.Context, string) (map[string]any, error) {
	return map[string]any{"object": "masterPasswordPolicy"}, nil
}
func (NoPolicies) EnforceTwoFactorPolicy(context.Context, string, string, bool, int, netip.Addr) error {
	return nil
}

// ---- Protected-action OTP ----

// ProtectedActionVerifier checks the protected-action OTP (a code mailed
// through /api/accounts/request-otp) that stands in for the master password
// in upstream's PasswordOrOtpData. The twofactor module implements it;
// accounts.CheckSecret consults it, so modules that twofactor imports can
// still accept the OTP.
type ProtectedActionVerifier interface {
	// VerifyOTP verifies and consumes the user's pending OTP; it returns an
	// *httpx.Error suitable for the client when the OTP is not valid.
	VerifyOTP(ctx context.Context, u *model.User, otp string) error
}

// NoProtectedAction is the default: no OTP is ever valid.
type NoProtectedAction struct{}

func (NoProtectedAction) isDefault() {}
func (NoProtectedAction) VerifyOTP(context.Context, *model.User, string) error {
	return httpx.BadRequest("Protected action token not found, try sending the code again or restart the process.")
}

// SetProtectedAction installs the protected-action OTP verifier.
func (h *Hooks) SetProtectedAction(v ProtectedActionVerifier) {
	setOnce(h, &h.protected, v, "ProtectedAction")
}

// ProtectedAction returns the protected-action OTP verifier.
func (h *Hooks) ProtectedAction() ProtectedActionVerifier {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.protected
}

// SetPolicies installs the policy provider.
func (h *Hooks) SetPolicies(p Policies) { setOnce(h, &h.policies, p, "Policies") }

// Policies returns the policy provider.
func (h *Hooks) Policies() Policies { h.mu.RLock(); defer h.mu.RUnlock(); return h.policies }

// ---- Login with device (auth requests) ----

// ErrAuthRequestInvalid is returned by AuthRequests for any rejected request.
var ErrAuthRequestInvalid = errors.New("auth request invalid")

// AuthRequests is implemented by the module owning /api/auth-requests.
type AuthRequests interface {
	// VerifyLogin checks a password-grant login that carries "authRequest"
	// instead of a master password hash: the request must belong to userID,
	// be approved, unused, younger than 5 minutes and come from ip;
	// accessCode must match (constant time); and deviceIdentifier (the
	// logging-in device) must be the device that created the request.
	VerifyLogin(ctx context.Context, userID, authRequestID, accessCode, deviceIdentifier string, ip netip.Addr) error
	// MarkUsed records the authentication date; false when it was already used.
	MarkUsed(ctx context.Context, authRequestID string) (bool, error)
}

// NoAuthRequests is the default: login with device is not available.
type NoAuthRequests struct{}

func (NoAuthRequests) isDefault() {}
func (NoAuthRequests) VerifyLogin(context.Context, string, string, string, string, netip.Addr) error {
	return ErrAuthRequestInvalid
}
func (NoAuthRequests) MarkUsed(context.Context, string) (bool, error) { return false, nil }

// SetAuthRequests installs the provider.
func (h *Hooks) SetAuthRequests(a AuthRequests) { setOnce(h, &h.authRequests, a, "AuthRequests") }

// AuthRequests returns the provider.
func (h *Hooks) AuthRequests() AuthRequests {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.authRequests
}

// ---- SSO sessions ----

// ErrSSOUnavailable is returned by SSOSessions.Refresh when the identity
// provider could not be asked (down, misconfigured): the refresh fails with
// a 503 and the client keeps its session for a later try.
var ErrSSOUnavailable = errors.New("identity provider unavailable")

// SSOSessions is implemented by the sso module.
type SSOSessions interface {
	// Refresh runs on the refresh_token grant of a chain issued to an SSO
	// login (auth method "sso"), before new tokens are issued. nil lets the
	// refresh go on; ErrSSOUnavailable answers 503; any other error ends
	// the session (invalid_grant).
	Refresh(ctx context.Context, u *model.User, dev *model.Device) error
}

// NoSSOSessions is the default: SSO chains are refused (fail closed).
type NoSSOSessions struct{}

func (NoSSOSessions) isDefault() {}
func (NoSSOSessions) Refresh(context.Context, *model.User, *model.Device) error {
	return errors.New("sso is not available")
}

// SetSSOSessions installs the provider.
func (h *Hooks) SetSSOSessions(s SSOSessions) { setOnce(h, &h.ssoSessions, s, "SSOSessions") }

// SSOSessions returns the provider.
func (h *Hooks) SSOSessions() SSOSessions {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.ssoSessions
}

// ---- User lifecycle (multiple subscribers) ----

// RegistrationInfo describes how an account was registered.
type RegistrationInfo struct {
	// InvitationTaken is true when an admin/org invitation row existed for the email.
	InvitationTaken bool
	// OrgMemberID is set for registration through an org invite link.
	OrgMemberID string
	// EmergencyAccessID is set for registration through an emergency access invite link.
	EmergencyAccessID string
	EmailVerified     bool
}

// OnRegistrationAllowed adds a check consulted when open signups are closed:
// if any check returns true, the email may register (e.g. emergency access
// invited the email). emailVerified says whether the request proved control
// of the address (a mailed verification token); a check that grants an
// invitation to whoever knows the address must require it when the server
// can send mail.
func (h *Hooks) OnRegistrationAllowed(f func(ctx context.Context, email string, emailVerified bool) (bool, error)) {
	h.mu.Lock()
	h.registrationAllowed = append(h.registrationAllowed, f)
	h.mu.Unlock()
}

// RegistrationAllowed runs the checks added with OnRegistrationAllowed.
func (h *Hooks) RegistrationAllowed(ctx context.Context, email string, emailVerified bool) (bool, error) {
	h.mu.RLock()
	fs := append([]func(context.Context, string, bool) (bool, error){}, h.registrationAllowed...)
	h.mu.RUnlock()
	for _, f := range fs {
		ok, err := f(ctx, email, emailVerified)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// OnAfterRegister adds a function run after an account finished registration
// (e.g. orgs accepts pending memberships, emergency accepts invitations).
// Errors are logged, not returned to the client: the account exists already.
func (h *Hooks) OnAfterRegister(f func(ctx context.Context, u *model.User, info RegistrationInfo) error) {
	h.mu.Lock()
	h.afterRegister = append(h.afterRegister, f)
	h.mu.Unlock()
}

// AfterRegister runs the OnAfterRegister functions and returns all errors joined.
func (h *Hooks) AfterRegister(ctx context.Context, u *model.User, info RegistrationInfo) error {
	h.mu.RLock()
	fs := append([]func(context.Context, *model.User, RegistrationInfo) error{}, h.afterRegister...)
	h.mu.RUnlock()
	var errs []error
	for _, f := range fs {
		errs = append(errs, f(ctx, u, info))
	}
	return errors.Join(errs...)
}

// OnBeforeUserDelete adds a function run inside the delete transaction
// before the user row is removed. Returning an error (an *httpx.Error for a
// client message, e.g. "Can't delete last owner") aborts the deletion. Use
// it to refuse and for database-only cleanup (rows keyed by email). It must
// not touch anything outside the transaction (files, mail, push): the
// transaction can still roll back after it ran, and what it did outside the
// database would stay done. Such work goes through OnUserDeleteCleanup.
func (h *Hooks) OnBeforeUserDelete(f func(ctx context.Context, tx *store.Store, u *model.User) error) {
	h.mu.Lock()
	h.beforeUserDelete = append(h.beforeUserDelete, f)
	h.mu.Unlock()
}

// OnUserDeleteCleanup adds a function run inside the delete transaction,
// after every OnBeforeUserDelete function accepted. It reads what it needs
// and returns the file removal to finish once the transaction has
// committed (Deps.PrepareRemoval; nil for none). The removal is cancelled,
// files kept, when the deletion fails.
func (h *Hooks) OnUserDeleteCleanup(f func(ctx context.Context, tx *store.Store, u *model.User) (*Removal, error)) {
	h.mu.Lock()
	h.userDeleteCleanup = append(h.userDeleteCleanup, f)
	h.mu.Unlock()
}

// BeforeUserDelete runs the OnBeforeUserDelete functions (stopping at the
// first error), then the OnUserDeleteCleanup collectors, so everything that
// can refuse runs before anything is collected. The caller runs Done on the
// returned removals only after the transaction committed, and Cancel on
// them otherwise (they may be partial when an error is returned).
func (h *Hooks) BeforeUserDelete(ctx context.Context, tx *store.Store, u *model.User) (Removals, error) {
	h.mu.RLock()
	fs := append([]func(context.Context, *store.Store, *model.User) error{}, h.beforeUserDelete...)
	cs := append([]func(context.Context, *store.Store, *model.User) (*Removal, error){}, h.userDeleteCleanup...)
	h.mu.RUnlock()
	for _, f := range fs {
		if err := f(ctx, tx, u); err != nil {
			return nil, err
		}
	}
	var rs Removals
	for _, f := range cs {
		r, err := f(ctx, tx, u)
		if r != nil {
			rs = append(rs, r)
		}
		if err != nil {
			return rs, err
		}
	}
	return rs, nil
}

// OnAfterEmailChange adds a function run after a user changed their email.
func (h *Hooks) OnAfterEmailChange(f func(ctx context.Context, u *model.User, oldEmail string) error) {
	h.mu.Lock()
	h.afterEmailChange = append(h.afterEmailChange, f)
	h.mu.Unlock()
}

// AfterEmailChange runs the OnAfterEmailChange functions.
func (h *Hooks) AfterEmailChange(ctx context.Context, u *model.User, oldEmail string) error {
	h.mu.RLock()
	fs := append([]func(context.Context, *model.User, string) error{}, h.afterEmailChange...)
	h.mu.RUnlock()
	var errs []error
	for _, f := range fs {
		errs = append(errs, f(ctx, u, oldEmail))
	}
	return errors.Join(errs...)
}

// ---- Extra OAuth grants on /identity/connect/token ----

// GrantHandler handles one grant_type of /identity/connect/token. form keys
// are normalized (see httpx.Form). Handlers that log a user in should finish
// with identity.CompleteLogin so the response shape stays identical.
type GrantHandler func(w http.ResponseWriter, r *http.Request, form httpx.Form) error

// RegisterGrant adds a grant type (e.g. "send_access" from sends,
// "webauthn" for passkey login). Built-in grants (password, refresh_token,
// client_credentials) cannot be replaced.
func (h *Hooks) RegisterGrant(grantType string, f GrantHandler) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch grantType {
	case "password", "refresh_token", "client_credentials":
		panic("app: grant " + grantType + " is built in")
	}
	if h.grants == nil {
		h.grants = map[string]GrantHandler{}
	}
	if _, dup := h.grants[grantType]; dup {
		panic("app: grant " + grantType + " registered twice")
	}
	h.grants[grantType] = f
}

// Grant returns the handler of an extra grant type.
func (h *Hooks) Grant(grantType string) (GrantHandler, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	g, ok := h.grants[grantType]
	return g, ok
}

// ---- Sections of GET /api/sync owned by other modules ----

// SyncSection returns one top-level field of the /api/sync response for a
// user (e.g. "sends", "collections", "policies"). The value must be the JSON
// array clients expect; return an empty slice, never nil.
type SyncSection func(ctx context.Context, userID string) (any, error)

// RegisterSyncSection lets the owning module (sends, orgs) contribute its
// part of the sync response so vault does not need to know its JSON shape.
// vault answers an empty array for sections nobody registered.
func (h *Hooks) RegisterSyncSection(name string, f SyncSection) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.syncSections == nil {
		h.syncSections = map[string]SyncSection{}
	}
	if _, dup := h.syncSections[name]; dup {
		panic("app: sync section " + name + " registered twice")
	}
	h.syncSections[name] = f
}

// SyncSection returns the provider of a sync section.
func (h *Hooks) SyncSection(name string) (SyncSection, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	f, ok := h.syncSections[name]
	return f, ok
}

// ---- Organization event log ----

// Event is one audit event. Type uses the Bitwarden EventType numbers
// (vaultwarden src/db/models/event.rs). Empty ids are stored as NULL.
type Event struct {
	Type         int
	ActingUserID string
	UserID       string
	OrgID        string
	CipherID     string
	CollectionID string
	GroupID      string
	OrgUserID    string
	PolicyID     string
	DeviceType   int
	IP           netip.Addr
}

// EventLogger records audit events. The orgs module provides it; the default
// drops them. Logging must never fail a request: implementations log errors.
type EventLogger interface {
	Log(ctx context.Context, e Event)
}

// NoEvents is the default: events are dropped.
type NoEvents struct{}

func (NoEvents) isDefault()                 {}
func (NoEvents) Log(context.Context, Event) {}

// SetEvents installs the event logger.
func (h *Hooks) SetEvents(e EventLogger) { setOnce(h, &h.events, e, "Events") }

// Events returns the event logger.
func (h *Hooks) Events() EventLogger { h.mu.RLock(); defer h.mu.RUnlock(); return h.events }
