package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// This file holds account helpers and response builders shared with other
// modules: identity uses them for registration and the login response, vault
// uses Profile and UserDecryption for /api/sync. Other modules import this
// package read-only.

// Limits on client-supplied strings, mirroring the official server's model
// validation. Encrypted strings are opaque but bounded.
const (
	MaxNameLen      = 50
	MaxHintLen      = 50
	MaxEmailLen     = 256
	MaxEncStringLen = 20_000
	MaxKeyLen       = 10_000
)

// NewUser returns an unsaved user with server defaults: fresh id, salt and
// security stamp, default client KDF.
func NewUser(d *app.Deps, email string) *model.User {
	now := d.Now()
	email = store.NormalizeEmail(email)
	return &model.User{
		ID:                 crypto.NewUUID(),
		Enabled:            true,
		CreatedAt:          now,
		UpdatedAt:          now,
		Email:              email,
		Name:               email,
		Salt:               crypto.NewPasswordSalt(),
		PasswordIterations: d.Config.PasswordIterations,
		SecurityStamp:      crypto.NewUUID(),
		EquivalentDomains:  "[]",
		ExcludedGlobals:    "[]",
		ClientKDFType:      model.KDFPBKDF2,
		ClientKDFIter:      d.Config.ClientKDFIter,
	}
}

// SetPassword stores the server-side hash of clientHash with a fresh salt and
// at least the configured iteration count. The caller rotates the stamp.
//
// It also drops the personal API key: the key logs in without the master
// password or 2FA, so one obtained before a password change (often the
// reaction to a compromise) must not survive it. The key is shown only
// once anyway, so the user creates a new one. Upstream keeps it.
func SetPassword(cfg *config.Config, u *model.User, clientHash string) {
	u.APIKey = nil
	u.Salt = crypto.NewPasswordSalt()
	u.PasswordIterations = max(u.PasswordIterations, cfg.PasswordIterations)
	u.PasswordHash = crypto.HashPassword(clientHash, u.Salt, u.PasswordIterations)
}

// CheckPasswordLimited is CheckPassword for authenticated endpoints: the
// hashing runs under the user's budget and the global concurrency cap
// (Limiters.HashSlot). It answers 429 when over budget and the generic
// "Invalid password" error on a mismatch.
func CheckPasswordLimited(ctx context.Context, d *app.Deps, u *model.User, clientHash string) error {
	release, err := d.Limits.HashSlot(ctx, u.ID)
	if err != nil {
		return err
	}
	defer release()
	if !u.HasMasterPassword() || !CheckPassword(u, clientHash) {
		return httpx.BadRequest("Invalid password")
	}
	return nil
}

// CheckPassword verifies clientHash against the user's stored hash.
func CheckPassword(u *model.User, clientHash string) bool {
	return crypto.VerifyPassword(clientHash, u.Salt, u.PasswordHash, u.PasswordIterations)
}

// CheckSecret is upstream's PasswordOrOtpData check for protected actions:
// the master password hash when one is sent, otherwise the protected-action
// OTP, verified and consumed by the twofactor module through
// app.Hooks.ProtectedAction. The OTP is accepted only for users without a
// master password: for everyone else it would let a stolen access token plus
// access to the mailbox stand in for the master password.
func CheckSecret(ctx context.Context, d *app.Deps, u *model.User, masterPasswordHash, otp string) error {
	switch {
	case masterPasswordHash != "":
		return CheckPasswordLimited(ctx, d, u, masterPasswordHash)
	case strings.TrimSpace(otp) != "":
		if u.HasMasterPassword() {
			return httpx.BadRequest("Invalid password")
		}
		return d.Hooks.ProtectedAction().VerifyOTP(ctx, u, otp)
	}
	return httpx.BadRequest("No validation provided")
}

// UpgradePasswordIterations re-hashes after a successful password check when
// the configured iteration count was raised. Best effort.
func UpgradePasswordIterations(ctx context.Context, d *app.Deps, u *model.User, clientHash string) {
	if u.PasswordIterations >= d.Config.PasswordIterations {
		return
	}
	newHash := crypto.HashPassword(clientHash, u.Salt, d.Config.PasswordIterations)
	if err := d.Store.UpdatePasswordIterations(ctx, u, newHash, d.Config.PasswordIterations); err != nil {
		d.Log.Warn("upgrading password iterations failed", "user", u.ID, "err", err)
	}
}

// SaveError maps an error from saving a user to a client error. A stale
// write (the user changed after this request loaded it, e.g. a password
// change finished meanwhile) is refused with 409 rather than overwriting
// the newer row; everything else is a 500.
func SaveError(err error) error {
	if errors.Is(err, store.ErrStale) {
		return httpx.Errorf(http.StatusConflict, "The account was changed by another request. Please try again.").WithErr(err)
	}
	return httpx.Internal(err)
}

// SaveWithNewStamp rotates the security stamp, saves the user, revokes
// every refresh token and forgets every 2FA remember-me token, all in one
// transaction. Existing access tokens fail the stamp check from then on. The
// remember tokens are cleared here, the one place every rotation goes through
// (password, KDF, email, key rotation, deauthorize, admin deauthorize and
// disable), so a device remembered before the rotation faces the second
// factor again. A pending e-mail change ends too: its code was requested
// under the old stamp, by a session the rotation has just ended.
func SaveWithNewStamp(ctx context.Context, d *app.Deps, u *model.User) error {
	u.SecurityStamp = crypto.NewUUID()
	u.StampException = nil
	u.EmailNew, u.EmailNewToken, u.EmailNewTokenExpiresAt = nil, nil, nil
	u.UpdatedAt = d.Now()
	return d.Store.Tx(ctx, func(tx *store.Store) error {
		if err := tx.UpdateUser(ctx, u); err != nil {
			return err
		}
		if err := tx.RevokeRefreshTokens(ctx, u.ID); err != nil {
			return err
		}
		if err := tx.ClearTwoFactorRemember(ctx, u.ID); err != nil {
			return err
		}
		// Pending and approved login-with-device requests belong to the old stamp.
		return tx.DeleteAuthRequestsForUser(ctx, u.ID)
	})
}

// ---- KDF ----

// KDF is the client KDF configuration.
type KDF struct {
	Type        int
	Iterations  int
	Memory      *int
	Parallelism *int
}

// KDFJSON accepts both the legacy flat names (kdf, kdfIterations, ...) and
// the nested names (kdfType, iterations, ...).
type KDFJSON struct {
	Kdf            *int `json:"kdf"`
	KdfType        *int `json:"kdfType"`
	KdfIterations  *int `json:"kdfIterations"`
	Iterations     *int `json:"iterations"`
	KdfMemory      *int `json:"kdfMemory"`
	Memory         *int `json:"memory"`
	KdfParallelism *int `json:"kdfParallelism"`
	Parallelism    *int `json:"parallelism"`
}

// KDF normalizes the JSON into a KDF; ok is false when type or iterations are missing.
func (k KDFJSON) KDF() (KDF, bool) {
	pick := func(a, b *int) *int {
		if a != nil {
			return a
		}
		return b
	}
	t, it := pick(k.Kdf, k.KdfType), pick(k.KdfIterations, k.Iterations)
	if t == nil || it == nil {
		return KDF{}, false
	}
	return KDF{Type: *t, Iterations: *it, Memory: pick(k.KdfMemory, k.Memory), Parallelism: pick(k.KdfParallelism, k.Parallelism)}, true
}

// Equal reports whether two KDF settings are identical.
func (k KDF) Equal(o KDF) bool {
	eq := func(a, b *int) bool { return (a == nil && b == nil) || (a != nil && b != nil && *a == *b) }
	return k.Type == o.Type && k.Iterations == o.Iterations && eq(k.Memory, o.Memory) && eq(k.Parallelism, o.Parallelism)
}

// UserKDF returns the user's current KDF.
func UserKDF(u *model.User) KDF {
	return KDF{Type: u.ClientKDFType, Iterations: u.ClientKDFIter, Memory: u.ClientKDFMemory, Parallelism: u.ClientKDFParallelism}
}

// ValidateKDF checks client KDF settings. PBKDF2 must use at least the
// configured default iterations (as upstream). Argon2id needs iterations >=
// 2 (vaultwarden accepts 1; the official server requires 2), memory 15-1024
// MiB and parallelism 1-16.
func ValidateKDF(cfg *config.Config, k KDF) error {
	switch k.Type {
	case model.KDFPBKDF2:
		if k.Iterations < cfg.ClientKDFIter {
			return httpx.BadRequest(fmt.Sprintf("PBKDF2 KDF iterations must be at least %d.", cfg.ClientKDFIter))
		}
		if k.Iterations > config.MaxClientKDFIter {
			return httpx.BadRequest(fmt.Sprintf("PBKDF2 KDF iterations must be at most %d.", config.MaxClientKDFIter))
		}
	case model.KDFArgon2id:
		if k.Iterations < 2 || k.Iterations > 10 {
			return httpx.BadRequest("Argon2 KDF iterations must be between 2 and 10.")
		}
		if k.Memory == nil || *k.Memory < 15 || *k.Memory > 1024 {
			return httpx.BadRequest("Argon2 memory must be between 15 MB and 1024 MB.")
		}
		if k.Parallelism == nil || *k.Parallelism < 1 || *k.Parallelism > 16 {
			return httpx.BadRequest("Argon2 parallelism must be between 1 and 16.")
		}
	default:
		return httpx.BadRequest("Unsupported KDF type.")
	}
	return nil
}

// KDFBelowMinimum reports whether stored KDF settings are weaker than what
// ValidateKDF accepts now (legacy low settings that were never upgraded, or
// from before the operator raised WARDEND_CLIENT_KDF_ITERATIONS). Values
// above the maximum are not "below".
func KDFBelowMinimum(cfg *config.Config, k KDF) bool {
	switch k.Type {
	case model.KDFPBKDF2:
		return k.Iterations < cfg.ClientKDFIter
	case model.KDFArgon2id:
		return k.Iterations < 2 || k.Memory == nil || *k.Memory < 15 || k.Parallelism == nil || *k.Parallelism < 1
	}
	return false
}

// ApplyKDF sets validated KDF settings on u.
func ApplyKDF(u *model.User, k KDF) {
	u.ClientKDFType, u.ClientKDFIter = k.Type, k.Iterations
	if k.Type == model.KDFArgon2id {
		u.ClientKDFMemory, u.ClientKDFParallelism = k.Memory, k.Parallelism
	} else {
		u.ClientKDFMemory, u.ClientKDFParallelism = nil, nil
	}
}

// ---- input validation ----

// ValidEncString reports whether s is a well-formed encrypted string of at
// most limit bytes (crypto.ValidEncString: a port of upstream's
// EncryptedStringAttribute). The content stays opaque.
func ValidEncString(s string, limit int) bool {
	return len(s) <= limit && crypto.ValidEncString(s)
}

// ValidEmail is a conservative syntax check: one "@", non-empty local part
// and a dotted or single-label domain, no spaces or control characters.
//
// Only ASCII is accepted. Upstream (StrictEmailAddress) requires an ASCII
// local part but lets the domain hold any Unicode letter; wardend is stricter
// on the domain on purpose: an internationalised domain must be given in its
// punycode form (xn--...), so no look-alike of an existing address (Cyrillic
// "а" for "a") can be registered next to it, and the lowercase mapping that
// derives the account salt is the same in every client. Call it where an
// address enters the system (registration, email change, invites, send email
// lists, admin invite), never on a stored address: existing accounts keep
// working whatever they hold.
func ValidEmail(e string) bool {
	if len(e) < 3 || len(e) > MaxEmailLen {
		return false
	}
	at := strings.LastIndexByte(e, '@')
	if at < 1 || at == len(e)-1 || strings.Count(e, "@") != 1 {
		return false
	}
	for _, c := range e {
		if c <= ' ' || c >= 0x7f || c == '<' || c == '>' || c == '"' || c == ',' || c == ';' || c == '\\' {
			return false
		}
	}
	dom := e[at+1:]
	return !strings.HasPrefix(dom, ".") && !strings.HasSuffix(dom, ".") && !strings.Contains(dom, "..")
}

// CleanHint trims a password hint; empty becomes nil.
func CleanHint(h *string) *string {
	if h == nil {
		return nil
	}
	t := strings.TrimSpace(*h)
	if t == "" {
		return nil
	}
	return &t
}

// CheckHint enforces the hint setting and length.
func CheckHint(cfg *config.Config, h *string) error {
	if h == nil {
		return nil
	}
	if !cfg.PasswordHintsAllowed {
		return httpx.BadRequest("Password hints are disabled by the administrator. Remove the hint and try again.")
	}
	if len([]rune(*h)) > MaxHintLen {
		return httpx.BadRequest("The field MasterPasswordHint must be a string with a maximum length of 50.")
	}
	return nil
}

// ---- response builders ----

// FormatDate renders a timestamp the way clients expect.
func FormatDate(t time.Time) string { return t.UTC().Format(store.TimeFormat) }

// AccountKeys returns the "accountKeys"/"AccountKeys" object, or nil when the
// user has no key pair yet.
func AccountKeys(ctx context.Context, d *app.Deps, u *model.User) (any, error) {
	if u.PrivateKey == nil {
		return nil, nil
	}
	var signedPub, sigPair, secState any
	if u.IsV2() {
		kp, err := d.Store.GetSignatureKeyPair(ctx, u.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if kp != nil {
			signedPub = u.SignedPublicKey
			sigPair = map[string]any{
				"wrappedSigningKey":  kp.SigningKey,
				"verifyingKey":       kp.VerifyingKey,
				"signatureAlgorithm": signatureAlgorithmName(kp.SignatureAlgorithm),
				"object":             "signatureKeyPair",
			}
			secState = map[string]any{"securityState": u.SecurityState, "securityVersion": u.SecurityVersion}
		}
	}
	return map[string]any{
		"publicKeyEncryptionKeyPair": map[string]any{
			"wrappedPrivateKey": u.PrivateKey,
			"publicKey":         u.PublicKey,
			"signedPublicKey":   signedPub,
			"object":            "publicKeyEncryptionKeyPair",
		},
		"securityState":    secState,
		"signatureKeyPair": sigPair,
		"object":           "privateKeys",
	}, nil
}

func signatureAlgorithmName(a int) string {
	if a == 1 {
		return "mldsa44"
	}
	return "ed25519"
}

func signatureAlgorithmFromName(s string) (int, bool) {
	switch strings.ToLower(s) {
	case "ed25519":
		return 0, true
	case "mldsa44":
		return 1, true
	}
	return 0, false
}

// PublicKeys returns the "publicKeys" object for /api/users/{id}/keys.
func PublicKeys(ctx context.Context, d *app.Deps, u *model.User) (map[string]any, error) {
	var signedPub, verifying any
	if u.IsV2() {
		kp, err := d.Store.GetSignatureKeyPair(ctx, u.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if kp != nil {
			signedPub, verifying = u.SignedPublicKey, kp.VerifyingKey
		}
	}
	return map[string]any{"publicKey": u.PublicKey, "signedPublicKey": signedPub, "verifyingKey": verifying, "object": "publicKeys"}, nil
}

// UserDecryption returns the "UserDecryptionOptions" (login) / "userDecryption"
// (sync) object. Without SSO only the master password option exists, plus
// "webAuthnPrfOptions" for passkeys that can unlock the vault (left out when
// there are none, as upstream).
func UserDecryption(ctx context.Context, st *store.Store, u *model.User) (map[string]any, error) {
	has := u.HasMasterPassword()
	var unlock any
	if has {
		unlock = map[string]any{
			"kdf": map[string]any{
				"kdfType":     u.ClientKDFType,
				"iterations":  u.ClientKDFIter,
				"memory":      u.ClientKDFMemory,
				"parallelism": u.ClientKDFParallelism,
			},
			"masterKeyEncryptedUserKey": u.AKey,
			"masterKeyWrappedUserKey":   u.AKey,
			"salt":                      u.MasterPasswordSalt(),
			"containedKeyId":            u.KeyID,
		}
	}
	out := map[string]any{
		"hasMasterPassword":    has,
		"masterPasswordUnlock": unlock,
		"object":               "userDecryptionOptions",
	}
	if u.KeyID != nil {
		out["userKeyId"] = *u.KeyID
	}
	if u.V2UpgradeToken != nil {
		var v any
		if json.Unmarshal([]byte(*u.V2UpgradeToken), &v) == nil {
			out["v2UpgradeToken"] = v
		}
	}
	creds, err := st.ListWebAuthnCredentials(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("list passkeys: %w", err)
	}
	var prf []any
	for _, c := range creds {
		if c.PRFEnabled() {
			prf = append(prf, map[string]any{"encryptedPrivateKey": c.EncryptedPrivateKey,
				"encryptedUserKey": c.EncryptedUserKey, "credentialId": c.CredentialID, "transports": []string{}})
		}
	}
	if len(prf) > 0 {
		out["webAuthnPrfOptions"] = prf
	}
	return out, nil
}

// MasterPasswordPolicy returns the policy object for login responses.
func MasterPasswordPolicy(ctx context.Context, d *app.Deps, u *model.User) map[string]any {
	p, err := d.Hooks.Policies().MasterPasswordPolicy(ctx, u.ID)
	if err != nil || p == nil {
		if err != nil {
			d.Log.Error("master password policy", "err", err)
		}
		return map[string]any{"object": "masterPasswordPolicy"}
	}
	// No organization policy: with SSO, WARDEND_SSO_MASTER_PASSWORD_POLICY
	// (as vaultwarden).
	if sp := d.Config.SSO.MasterPasswordPolicy; len(p) <= 1 && d.Config.SSO.Enabled && sp != nil {
		out := map[string]any{"object": "masterPasswordPolicy"}
		for k, v := range sp {
			out[k] = v
		}
		return out
	}
	return p
}

// Profile returns the profile object (GET /api/accounts/profile and the
// "profile" of /api/sync).
func Profile(ctx context.Context, d *app.Deps, u *model.User) (map[string]any, error) {
	orgs, err := d.Hooks.ProfileOrgs().ProfileOrganizations(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("profile organizations: %w", err)
	}
	if orgs == nil {
		orgs = []any{}
	}
	tf, err := d.Hooks.TwoFactor().Enabled(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("two factor enabled: %w", err)
	}
	keys, err := AccountKeys(ctx, d, u)
	if err != nil {
		return nil, err
	}
	status := 0
	if !u.HasMasterPassword() {
		status = 1 // invited
	}
	return map[string]any{
		"_status":                 status,
		"accountKeys":             keys,
		"id":                      u.ID,
		"name":                    u.Name,
		"email":                   u.Email,
		"emailVerified":           d.EmailVerified(u),
		"premium":                 true,
		"premiumFromOrganization": false,
		"culture":                 "en-US",
		"twoFactorEnabled":        tf,
		"key":                     u.AKey,
		"privateKey":              u.PrivateKey,
		"securityStamp":           u.SecurityStamp,
		"organizations":           orgs,
		"providers":               []any{},
		"providerOrganizations":   []any{},
		"forcePasswordReset":      false,
		"avatarColor":             u.AvatarColor,
		"usesKeyConnector":        false,
		"creationDate":            FormatDate(u.CreatedAt),
		"object":                  "profile",
	}, nil
}

// ---- account keys in requests ----

// KeysJSON is the legacy "keys" object of registration and POST /accounts/keys.
type KeysJSON struct {
	EncryptedPrivateKey string `json:"encryptedPrivateKey"`
	PublicKey           string `json:"publicKey"`
}

// AccountKeysJSON is the newer "accountKeys" object; with signature key pair
// and security state it describes a v2 account.
type AccountKeysJSON struct {
	UserKeyEncryptedAccountPrivateKey string `json:"userKeyEncryptedAccountPrivateKey"`
	AccountPublicKey                  string `json:"accountPublicKey"`
	PublicKeyEncryptionKeyPair        *struct {
		WrappedPrivateKey string  `json:"wrappedPrivateKey"`
		PublicKey         string  `json:"publicKey"`
		SignedPublicKey   *string `json:"signedPublicKey"`
	} `json:"publicKeyEncryptionKeyPair"`
	SignatureKeyPair *struct {
		SignatureAlgorithm string `json:"signatureAlgorithm"`
		WrappedSigningKey  string `json:"wrappedSigningKey"`
		VerifyingKey       string `json:"verifyingKey"`
	} `json:"signatureKeyPair"`
	SecurityState *struct {
		SecurityState   string `json:"securityState"`
		SecurityVersion int    `json:"securityVersion"`
	} `json:"securityState"`
}

// ValidatedKeys are account keys ready to apply to a user.
type ValidatedKeys struct {
	PrivateKey, PublicKey string
	V2                    *ValidatedV2Keys
}

// ValidatedV2Keys are the v2 additions.
type ValidatedV2Keys struct {
	SignedPublicKey, SigningKey, VerifyingKey string
	SignatureAlgorithm                        int
	SecurityState                             string
	SecurityVersion                           int
}

func required(v, field string, limit int) (string, error) {
	if strings.TrimSpace(v) == "" {
		return "", httpx.BadRequest("The " + field + " field is required.")
	}
	if len(v) > limit {
		return "", httpx.BadRequest("The field " + field + " is too long.")
	}
	return v, nil
}

// requiredEnc is required for a value that must also be an encrypted string.
func requiredEnc(v, field string, limit int) (string, error) {
	v, err := required(v, field, limit)
	if err != nil {
		return "", err
	}
	if !ValidEncString(v, limit) {
		return "", httpx.BadRequest("The field " + field + " is not a valid encrypted string.")
	}
	return v, nil
}

// requiredPublicKey is required for the account public key: base64 SPKI of
// an RSA key (crypto.ValidPublicKey). current is the key the account stores
// already, if any: stored rows are never re-validated, so resending it (key
// rotation) is accepted as is.
func requiredPublicKey(v string, current *string) (string, error) {
	v, err := required(v, "PublicKey", MaxKeyLen)
	if err != nil {
		return "", err
	}
	if current != nil && *current == v {
		return v, nil
	}
	if !crypto.ValidPublicKey(v) {
		return "", httpx.BadRequest("The field PublicKey is not a valid RSA public key.")
	}
	return v, nil
}

// ValidateAccountKeys accepts either accountKeys (preferred) or legacy keys.
func ValidateAccountKeys(ak *AccountKeysJSON, legacy *KeysJSON) (*ValidatedKeys, error) {
	return ValidateAccountKeysFor(ak, legacy, nil)
}

// ValidateAccountKeysFor is ValidateAccountKeys for an account that stores
// the public key current already (key rotation).
func ValidateAccountKeysFor(ak *AccountKeysJSON, legacy *KeysJSON, current *string) (*ValidatedKeys, error) {
	if ak != nil {
		priv, pub := ak.UserKeyEncryptedAccountPrivateKey, ak.AccountPublicKey
		var signedPub *string
		if kp := ak.PublicKeyEncryptionKeyPair; kp != nil {
			priv, pub, signedPub = kp.WrappedPrivateKey, kp.PublicKey, kp.SignedPublicKey
		}
		var err error
		if priv, err = requiredEnc(priv, "WrappedPrivateKey", MaxEncStringLen); err != nil {
			return nil, err
		}
		if pub, err = requiredPublicKey(pub, current); err != nil {
			return nil, err
		}
		out := &ValidatedKeys{PrivateKey: priv, PublicKey: pub}
		switch {
		case signedPub != nil && ak.SignatureKeyPair != nil && ak.SecurityState != nil:
			v2 := &ValidatedV2Keys{SecurityVersion: ak.SecurityState.SecurityVersion}
			if v2.SignedPublicKey, err = required(*signedPub, "SignedPublicKey", MaxEncStringLen); err != nil {
				return nil, err
			}
			if v2.SigningKey, err = requiredEnc(ak.SignatureKeyPair.WrappedSigningKey, "WrappedSigningKey", MaxEncStringLen); err != nil {
				return nil, err
			}
			if v2.VerifyingKey, err = required(ak.SignatureKeyPair.VerifyingKey, "VerifyingKey", MaxKeyLen); err != nil {
				return nil, err
			}
			if v2.SecurityState, err = required(ak.SecurityState.SecurityState, "SecurityState", 10_000); err != nil {
				return nil, err
			}
			alg, ok := signatureAlgorithmFromName(ak.SignatureKeyPair.SignatureAlgorithm)
			if !ok {
				return nil, httpx.BadRequest("Unsupported signature algorithm.")
			}
			v2.SignatureAlgorithm = alg
			out.V2 = v2
		case signedPub == nil && ak.SignatureKeyPair == nil && ak.SecurityState == nil:
		default:
			return nil, httpx.BadRequest("Invalid account keys: the signed public key, signature key pair and security state must either all be present or all be absent")
		}
		return out, nil
	}
	if legacy == nil {
		return nil, httpx.BadRequest("PublicKey and WrappedPrivateKey not found in RequestModel")
	}
	priv, err := requiredEnc(legacy.EncryptedPrivateKey, "EncryptedPrivateKey", MaxEncStringLen)
	if err != nil {
		return nil, err
	}
	pub, err := requiredPublicKey(legacy.PublicKey, current)
	if err != nil {
		return nil, err
	}
	return &ValidatedKeys{PrivateKey: priv, PublicKey: pub}, nil
}

// Apply sets the keys on u and, for v2, saves the signature key pair (u must
// exist in the database for that). Call inside the transaction saving u.
func (k *ValidatedKeys) Apply(ctx context.Context, tx *store.Store, u *model.User, now time.Time) error {
	priv, pub := k.PrivateKey, k.PublicKey
	u.PrivateKey, u.PublicKey = &priv, &pub
	if k.V2 == nil {
		return nil
	}
	sp, ss, sv := k.V2.SignedPublicKey, k.V2.SecurityState, k.V2.SecurityVersion
	u.SignedPublicKey, u.SecurityState, u.SecurityVersion = &sp, &ss, &sv
	return tx.UpsertSignatureKeyPair(ctx, &model.UserSignatureKeyPair{
		ID: crypto.NewUUID(), UserID: u.ID, SignatureAlgorithm: k.V2.SignatureAlgorithm,
		SigningKey: k.V2.SigningKey, VerifyingKey: k.V2.VerifyingKey, CreatedAt: now, UpdatedAt: now,
	})
}
