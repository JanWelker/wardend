// Package model holds plain structs for every database table. They carry no
// behaviour beyond small helpers; queries live in internal/store and JSON
// shapes in the API modules.
package model

import (
	"strings"
	"time"
)

// KDF types as used by clients.
const (
	KDFPBKDF2   = 0
	KDFArgon2id = 1
)

// User is a row of users.
type User struct {
	ID                     string
	Enabled                bool
	CreatedAt              time.Time
	UpdatedAt              time.Time // also the account revision date
	VerifiedAt             *time.Time
	LastVerifyingAt        *time.Time
	LoginVerifyCount       int
	Email                  string // lowercase
	EmailNew               *string
	EmailNewToken          *string // SHA-256 of the emailed code
	EmailNewTokenExpiresAt *time.Time
	Name                   string
	PasswordHash           []byte // empty for invited users without an account yet
	Salt                   []byte
	PasswordIterations     int
	PasswordHint           *string
	AKey                   string // user key wrapped with the master key
	PrivateKey             *string
	PublicKey              *string
	TOTPRecover            *string // SHA-256 of the 2FA recovery code
	SecurityStamp          string
	StampException         *string
	EquivalentDomains      string // JSON
	ExcludedGlobals        string // JSON
	ClientKDFType          int
	ClientKDFIter          int
	ClientKDFMemory        *int
	ClientKDFParallelism   *int
	APIKey                 *string // SHA-256 of the personal API key
	AvatarColor            *string
	ExternalID             *string
	KeyID                  *string
	SignedPublicKey        *string
	SecurityState          *string
	SecurityVersion        *int
	V2UpgradeToken         *string
	// RowVersion is the users.row_version value this struct was loaded
	// with; store.UpdateUser refuses to overwrite a newer row.
	RowVersion int64
}

// HasMasterPassword reports whether the user finished registration.
func (u *User) HasMasterPassword() bool { return len(u.PasswordHash) > 0 }

// IsV2 reports whether the account has upgraded ("v2") account cryptography.
func (u *User) IsV2() bool {
	return u.SignedPublicKey != nil && u.SecurityState != nil && u.SecurityVersion != nil
}

// MasterPasswordSalt is the salt clients use for the master key: the
// normalized email.
func (u *User) MasterPasswordSalt() string { return strings.ToLower(strings.TrimSpace(u.Email)) }

// DisplayName returns the name or, when empty, the email.
func (u *User) DisplayName() string {
	if u.Name == "" {
		return u.Email
	}
	return u.Name
}

// UserSignatureKeyPair is a row of user_signature_key_pairs (v2 accounts).
type UserSignatureKeyPair struct {
	ID                 string
	UserID             string
	SignatureAlgorithm int
	SigningKey         string
	VerifyingKey       string
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// Invitation is a row of invitations.
type Invitation struct {
	Email string
}

// Device is a row of devices. ID is chosen by the client; the primary key is (ID, UserID).
type Device struct {
	ID               string
	UserID           string
	CreatedAt        time.Time
	UpdatedAt        time.Time
	Name             string
	Type             int
	PushUUID         *string
	PushToken        *string
	RefreshTokenHash string // "" when no refresh token is valid
	RefreshTokenPrev string // hash of the previous generation, accepted only in the grace window after RefreshRotatedAt
	RefreshExpiresAt *time.Time
	RefreshScope     *string
	RefreshStamp     string // users.security_stamp when the refresh chain started
	// RefreshRotatedAt is when the current generation replaced the previous
	// one; RefreshChainStartedAt when the chain started (login).
	RefreshRotatedAt      *time.Time
	RefreshChainStartedAt *time.Time
	TwoFactorRemember     *string // SHA-256 of the remember token
	EncryptedPrivateKey   *string
	EncryptedPublicKey    *string
	EncryptedUserKey      *string
}

// IsTrusted reports whether the device holds trusted-device encryption keys.
func (d *Device) IsTrusted() bool {
	return d.EncryptedUserKey != nil && d.EncryptedPublicKey != nil && d.EncryptedPrivateKey != nil
}

// TwoFactor is a row of twofactor.
type TwoFactor struct {
	ID       string
	UserID   string
	Type     int
	Enabled  bool
	Data     string
	LastUsed int64
}

// TwoFactorIncomplete is a row of twofactor_incomplete.
type TwoFactorIncomplete struct {
	UserID     string
	DeviceID   string
	DeviceName string
	DeviceType int
	LoginTime  time.Time
	IPAddress  string
}

// TwoFactorDuoContext is a row of twofactor_duo_ctx.
type TwoFactorDuoContext struct {
	State     string
	UserEmail string
	Nonce     string
	Exp       int64
}

// WebAuthnCredential is a row of webauthn_credentials (passkey login).
type WebAuthnCredential struct {
	ID                    string
	UserID                string
	Name                  string
	CredentialID          string
	Credential            string
	SupportsPRF           bool
	EncryptedUserKey      *string
	EncryptedPublicKey    *string
	EncryptedPrivateKey   *string
	LastChallengeIssuedAt *int64
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

// PRFEnabled reports whether the passkey can unlock the vault: it supports
// PRF and its complete PRF key set (user key, public and private key) is
// stored. Only such passkeys appear in user decryption options and must be
// re-wrapped by a key rotation.
func (c *WebAuthnCredential) PRFEnabled() bool {
	return c.SupportsPRF && c.EncryptedUserKey != nil && c.EncryptedPublicKey != nil && c.EncryptedPrivateKey != nil
}

// Organization is a row of organizations.
type Organization struct {
	ID           string
	Name         string
	BillingEmail string
	PrivateKey   *string
	PublicKey    *string
	KeyID        *string
}

// OrganizationAPIKey is a row of organization_api_key.
type OrganizationAPIKey struct {
	ID           string
	OrgID        string
	Type         int
	APIKeyHash   string
	RevisionDate time.Time
}

// Membership status and type values.
const (
	MembershipRevoked   = -1
	MembershipInvited   = 0
	MembershipAccepted  = 1
	MembershipConfirmed = 2

	MembershipOwner   = 0
	MembershipAdmin   = 1
	MembershipUser    = 2
	MembershipManager = 3
	MembershipCustom  = 4
)

// Membership is a row of users_organizations.
type Membership struct {
	ID                   string
	UserID               string
	OrgID                string
	InvitedByEmail       *string
	AccessAll            bool
	AKey                 string
	Status               int
	Type                 int
	ResetPasswordKey     *string
	ExternalID           *string
	ManageUsers          bool
	ManageGroups         bool
	ManagePolicies       bool
	CreateNewCollections bool
	EditAnyCollection    bool
	DeleteAnyCollection  bool
	AccessEventLogs      bool
	AccessImportExport   bool
	AccessReports        bool
	ManageResetPassword  bool
	V2UpgradeToken       *string
}

// Collection is a row of collections.
type Collection struct {
	ID                         string
	OrgID                      string
	Name                       string
	ExternalID                 *string
	DefaultUserID              *string
	DefaultUserCollectionEmail *string
}

// CollectionUser is a row of users_collections.
type CollectionUser struct {
	UserID        string
	CollectionID  string
	ReadOnly      bool
	HidePasswords bool
	Manage        bool
}

// CipherCollection is a row of ciphers_collections.
type CipherCollection struct {
	CipherID     string
	CollectionID string
}

// Group is a row of groups.
type Group struct {
	ID           string
	OrgID        string
	Name         string
	AccessAll    bool
	ExternalID   *string
	CreationDate time.Time
	RevisionDate time.Time
}

// GroupUser is a row of groups_users.
type GroupUser struct {
	GroupID      string
	MembershipID string
}

// CollectionGroup is a row of collections_groups.
type CollectionGroup struct {
	CollectionID  string
	GroupID       string
	ReadOnly      bool
	HidePasswords bool
	Manage        bool
}

// OrgPolicy is a row of org_policies.
type OrgPolicy struct {
	ID           string
	OrgID        string
	Type         int
	Enabled      bool
	Data         string
	RevisionDate time.Time
}

// Folder is a row of folders.
type Folder struct {
	ID        string
	CreatedAt time.Time
	UpdatedAt time.Time
	UserID    string
	Name      string
}

// FolderCipher is a row of folders_ciphers.
type FolderCipher struct {
	CipherID string
	FolderID string
}

// Cipher is a row of ciphers. Exactly one of UserID and OrgID is set.
type Cipher struct {
	ID              string
	CreatedAt       time.Time
	UpdatedAt       time.Time
	UserID          *string
	OrgID           *string
	Key             *string
	Type            int
	Name            string
	Notes           *string
	Fields          *string
	Data            string
	PasswordHistory *string
	DeletedAt       *time.Time
	Reprompt        *int
}

// Favorite is a row of favorites.
type Favorite struct {
	UserID   string
	CipherID string
}

// Archive is a row of archives.
type Archive struct {
	UserID     string
	CipherID   string
	ArchivedAt time.Time
}

// Attachment is a row of attachments. The file is stored in storage area
// "attachments" as <CipherID>/<ID>.
type Attachment struct {
	ID       string
	CipherID string
	FileName string
	FileSize int64
	AKey     *string
	// CreatedAt is when the row was created (the announcement of a v2
	// upload); UploadedAt is when its file was received and validated, nil
	// while the announced upload is still pending.
	CreatedAt  *time.Time
	UploadedAt *time.Time
}

// Send is a row of sends.
type Send struct {
	ID             string
	UserID         string
	Name           string
	Notes          *string
	Type           int
	AuthType       int
	Data           string
	AKey           string
	PasswordHash   []byte
	PasswordSalt   []byte
	PasswordIter   *int
	MaxAccessCount *int
	AccessCount    int
	Emails         *string
	CreationDate   time.Time
	RevisionDate   time.Time
	ExpirationDate *time.Time
	DeletionDate   time.Time
	Disabled       bool
	HideEmail      *bool
	// FileSize and FilePending describe a file Send's file (0 and false for
	// a text Send). Only the server sets them; the quota and the purge job
	// read them, never the client-influenced Data.
	FileSize    int64
	FilePending bool
}

// SendOTP is a row of sends_otp.
type SendOTP struct {
	SendID         string
	Email          string
	CodeHash       string
	CreationDate   time.Time
	RevisionDate   time.Time
	ExpirationDate time.Time
}

// EmergencyAccess is a row of emergency_access.
type EmergencyAccess struct {
	ID                  string
	GrantorID           string
	GranteeID           *string
	Email               *string
	KeyEncrypted        *string
	Type                int
	Status              int
	WaitTimeDays        int
	RecoveryInitiatedAt *time.Time
	LastNotificationAt  *time.Time
	UpdatedAt           time.Time
	CreatedAt           time.Time
	// ArmedAt: confirmed, or type/wait time last changed (cooling-off start).
	ArmedAt *time.Time
	// GrantorStamp: the grantor's security stamp at the last step forward.
	GrantorStamp *string
}

// AuthRequest is a row of auth_requests (login with device).
type AuthRequest struct {
	ID                      string
	UserID                  string
	OrgID                   *string
	RequestDeviceIdentifier string
	DeviceType              int
	RequestIP               string
	ResponseDeviceID        *string
	AccessCodeHash          string
	PublicKey               string
	EncKey                  *string
	MasterPasswordHash      *string
	Approved                *bool
	// UserStamp is the user's security stamp when the request was approved.
	UserStamp          *string
	CreationDate       time.Time
	ResponseDate       *time.Time
	AuthenticationDate *time.Time
}

// Event is a row of event.
type Event struct {
	ID             string
	Type           int
	UserID         *string
	OrgID          *string
	CipherID       *string
	CollectionID   *string
	GroupID        *string
	OrgUserID      *string
	ActUserID      *string
	DeviceType     *int
	IPAddress      *string
	Date           time.Time
	PolicyID       *string
	ProviderID     *string
	ProviderUserID *string
	ProviderOrgID  *string
	SendID         *string
}
