package vault

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// User key rotation (upstream RotateUserAccountKeysCommand, vaultwarden
// post_rotatekey). Everything wrapped with the old user key is replaced in
// one transaction: personal ciphers and folders, send keys, emergency
// access keys, account recovery keys, trusted-device and passkey keys, the
// account keys and the master-key-wrapped user key; then the security
// stamp is rotated, which logs out every session.
//
// The client must submit every item: a rotation that leaves out one of the
// user's ciphers, folders, sends or keys would leave it encrypted with a
// key that no longer exists, so it is rejected before anything is written.

// GET /api/accounts/key-management/key-rotation-data
func (h *handler) keyRotationData(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	s := h.d.Store
	orgs, err := s.VaultRotationOrgs(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	orgData := []any{}
	for _, o := range orgs {
		if o.PublicKey == "" {
			continue
		}
		orgData = append(orgData, map[string]any{"organizationId": o.OrgID, "organizationName": o.Name,
			"organizationPublicKey": o.PublicKey, "object": "organizationPasswordResetKeyData"})
	}
	eas, err := s.VaultRotationEmergencies(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	eaData := []any{}
	for _, e := range eas {
		if e.GranteeID == "" || e.PublicKey == nil {
			continue
		}
		eaData = append(eaData, map[string]any{"id": e.ID, "granteeId": e.GranteeID, "granteeName": e.GranteeName,
			"granteeEmail": e.GranteeEmail, "publicKey": *e.PublicKey, "object": "emergencyAccessKeyData"})
	}
	devs, err := s.ListDevices(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	devData := []any{}
	for _, d := range devs {
		if d.IsTrusted() {
			devData = append(devData, map[string]any{"id": d.ID, "encryptedPublicKey": d.EncryptedPublicKey,
				"encryptedUserKey": d.EncryptedUserKey, "object": "trustedDeviceKeyData"})
		}
	}
	pks, err := prfPasskeys(ctx, s, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	pkData := []any{}
	for _, p := range pks {
		pkData = append(pkData, map[string]any{"id": p.ID, "encryptedPublicKey": p.EncryptedPublicKey,
			"encryptedUserKey": p.EncryptedUserKey, "object": "passkeyKeyData"})
	}
	return httpx.JSON(w, map[string]any{
		"organizationPasswordResetKeyData": orgData,
		"emergencyAccessKeyData":           eaData,
		"trustedDeviceKeyData":             devData,
		"passkeyKeyData":                   pkData,
		"object":                           "keyRotationData",
	})
}

type rotateRequest struct {
	AccountUnlockData struct {
		MasterPasswordUnlockData struct {
			accounts.KDFJSON
			Email                       string  `json:"email"`
			MasterKeyAuthenticationHash string  `json:"masterKeyAuthenticationHash"`
			MasterKeyEncryptedUserKey   string  `json:"masterKeyEncryptedUserKey"`
			MasterPasswordHint          *string `json:"masterPasswordHint"`
			MasterPasswordSalt          *string `json:"masterPasswordSalt"`
			ContainedKeyID              *string `json:"containedKeyId"`
		} `json:"masterPasswordUnlockData"`
		EmergencyAccessUnlockData []struct {
			ID           string  `json:"id"`
			KeyEncrypted *string `json:"keyEncrypted"`
			WaitTimeDays *int    `json:"waitTimeDays"`
		} `json:"emergencyAccessUnlockData"`
		OrganizationAccountRecoveryUnlockData []struct {
			OrganizationID   string  `json:"organizationId"`
			ResetPasswordKey *string `json:"resetPasswordKey"`
		} `json:"organizationAccountRecoveryUnlockData"`
		PasskeyUnlockData []struct {
			ID                 string  `json:"id"`
			EncryptedUserKey   *string `json:"encryptedUserKey"`
			EncryptedPublicKey *string `json:"encryptedPublicKey"`
		} `json:"passkeyUnlockData"`
		DeviceKeyUnlockData []struct {
			DeviceID           string `json:"deviceId"`
			EncryptedUserKey   string `json:"encryptedUserKey"`
			EncryptedPublicKey string `json:"encryptedPublicKey"`
		} `json:"deviceKeyUnlockData"`
	} `json:"accountUnlockData"`
	AccountKeys *accounts.AccountKeysJSON `json:"accountKeys"`
	AccountData struct {
		Ciphers []cipherRequest `json:"ciphers"`
		Folders []struct {
			ID   *string `json:"id"`
			Name string  `json:"name"`
		} `json:"folders"`
		Sends []struct {
			ID  *string `json:"id"`
			Key string  `json:"key"`
		} `json:"sends"`
	} `json:"accountData"`
	OldMasterKeyAuthenticationHash string  `json:"oldMasterKeyAuthenticationHash"`
	OldUserKeyID                   *string `json:"oldUserKeyId"`
	NewUserKeyID                   *string `json:"newUserKeyId"`
}

func encType(s string) string {
	if i := strings.IndexByte(s, '.'); i > 0 {
		return s[:i]
	}
	return ""
}

func (h *handler) rotateUserAccountKeys(w http.ResponseWriter, r *http.Request) error {
	var req rotateRequest
	if err := httpx.DecodeJSON(w, r, h.maxImportBody, &req); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.User(ctx)
	if len(req.OldMasterKeyAuthenticationHash) > 1024 {
		return httpx.BadRequest("Invalid password")
	}
	if err := accounts.CheckPasswordLimited(ctx, h.d, u, req.OldMasterKeyAuthenticationHash); err != nil {
		return err
	}

	// ---- unlock data ----
	ul := &req.AccountUnlockData
	mp := &ul.MasterPasswordUnlockData
	k, ok := mp.KDF()
	if !ok || !k.Equal(accounts.UserKDF(u)) {
		return httpx.BadRequest("The provided master password unlock data is not valid for this user.")
	}
	salt := mp.Email
	if mp.MasterPasswordSalt != nil {
		salt = *mp.MasterPasswordSalt
	}
	if salt != u.MasterPasswordSalt() {
		return httpx.BadRequest("The provided master password unlock data is not valid for this user.")
	}
	if strings.TrimSpace(mp.MasterKeyAuthenticationHash) == "" || len(mp.MasterKeyAuthenticationHash) > 1024 {
		return httpx.BadRequest("The MasterKeyAuthenticationHash field is required.")
	}
	if !accounts.ValidEncString(mp.MasterKeyEncryptedUserKey, accounts.MaxEncStringLen) {
		return httpx.BadRequest("The MasterKeyEncryptedUserKey field is required.")
	}
	if (mp.ContainedKeyID == nil) != (req.NewUserKeyID == nil) ||
		(mp.ContainedKeyID != nil && *mp.ContainedKeyID != *req.NewUserKeyID) {
		return httpx.BadRequest("Invalid user key sent in master-password unlock data.")
	}
	hint := accounts.CleanHint(mp.MasterPasswordHint)
	if err := accounts.CheckHint(h.d.Config, hint); err != nil {
		return err
	}
	for _, ea := range ul.EmergencyAccessUnlockData {
		if ea.WaitTimeDays == nil || *ea.WaitTimeDays < 1 || *ea.WaitTimeDays > 32767 {
			return httpx.BadRequest("The field WaitTimeDays must be between 1 and 32767.")
		}
	}
	if u.KeyID != nil && req.OldUserKeyID != nil && *u.KeyID != *req.OldUserKeyID {
		return httpx.Errorf(http.StatusConflict, "The user key being rotated is not the current user key. Sync and try again.")
	}

	// ---- account keys: the key pair stays, only its wrapping changes ----
	if req.AccountKeys == nil {
		return httpx.BadRequest("The AccountKeys field is required.")
	}
	keys, err := accounts.ValidateAccountKeysFor(req.AccountKeys, nil, u.PublicKey)
	if err != nil {
		return err
	}
	if u.PublicKey == nil || *u.PublicKey != keys.PublicKey {
		return httpx.BadRequest("Changing the asymmetric keypair is not possible during key rotation")
	}
	if keys.V2 == nil {
		if u.IsV2() {
			return httpx.BadRequest("Cannot downgrade an account from v2 to v1 encryption during key rotation")
		}
		if encType(keys.PrivateKey) != "2" {
			return httpx.BadRequest("The provided account private key was not wrapped with AES-256-CBC-HMAC")
		}
	} else {
		if encType(keys.V2.SigningKey) != "7" || encType(keys.PrivateKey) != "7" {
			return httpx.BadRequest("The provided keys are not wrapped with XChaCha20-Poly1305.")
		}
		if u.IsV2() {
			kp, err := h.d.Store.GetSignatureKeyPair(ctx, u.ID)
			if err != nil {
				return httpx.BadRequest("The account is missing its signature key pair")
			}
			if kp.VerifyingKey != keys.V2.VerifyingKey {
				return httpx.BadRequest("Changing the verifying key is not possible during key rotation")
			}
		}
	}

	// ---- completeness: every item of the user must be re-encrypted ----
	ad := &req.AccountData
	for i := range ad.Ciphers {
		ad.Ciphers[i].normalize()
		if ad.Ciphers[i].ID == nil {
			return httpx.BadRequest("The Id field is required.")
		}
	}
	for _, s := range ad.Sends {
		if s.ID == nil {
			return httpx.BadRequest("The Id field is required.")
		}
		if !accounts.ValidEncString(s.Key, accounts.MaxEncStringLen) {
			return httpx.BadRequest("Invalid send key.")
		}
	}
	if err := validateImport(ad.Ciphers); err != nil {
		return err
	}
	s := h.d.Store
	snap, err := loadRotationSnapshot(ctx, s, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	ciphers, folders, sendIDs, eas, orgs, devs, pks := snap.ciphers, snap.folders, snap.sendIDs, snap.eas, snap.orgs, snap.devs, snap.pks

	givenCiphers := map[string]*cipherRequest{}
	for i := range ad.Ciphers {
		if ad.Ciphers[i].OrganizationID == nil {
			givenCiphers[*ad.Ciphers[i].ID] = &ad.Ciphers[i]
		}
	}
	for _, c := range ciphers {
		if givenCiphers[c.ID] == nil {
			return httpx.BadRequest("All existing ciphers must be included in the rotation")
		}
	}
	givenFolders := map[string]string{}
	for _, f := range ad.Folders {
		if f.ID != nil && *f.ID != "" {
			if err := validFolderName(f.Name); err != nil {
				return err
			}
			givenFolders[*f.ID] = f.Name
		}
	}
	for _, f := range folders {
		if _, ok := givenFolders[f.ID]; !ok {
			return httpx.BadRequest("All existing folders must be included in the rotation")
		}
	}
	givenSends := map[string]string{}
	for _, sd := range ad.Sends {
		givenSends[*sd.ID] = sd.Key
	}
	for _, id := range sendIDs {
		if _, ok := givenSends[id]; !ok {
			return httpx.BadRequest("All existing sends must be included in the rotation")
		}
	}
	givenEA := map[string]*string{}
	for _, ea := range ul.EmergencyAccessUnlockData {
		if _, dup := givenEA[ea.ID]; !dup {
			givenEA[ea.ID] = ea.KeyEncrypted
		}
	}
	for _, e := range eas {
		key, ok := givenEA[e.ID]
		if !ok {
			return httpx.BadRequest("All existing emergency access keys must be included in the rotation")
		}
		if key == nil || !accounts.ValidEncString(*key, accounts.MaxEncStringLen) {
			return httpx.BadRequest("Emergency access keys cannot be set to null during rotation.")
		}
	}
	givenOrgs := map[string]*string{}
	for _, o := range ul.OrganizationAccountRecoveryUnlockData {
		if _, dup := givenOrgs[o.OrganizationID]; !dup {
			givenOrgs[o.OrganizationID] = o.ResetPasswordKey
		}
	}
	for _, o := range orgs {
		key, ok := givenOrgs[o.OrgID]
		if !ok {
			return httpx.BadRequest("All existing reset password keys must be included in the rotation")
		}
		if key == nil || !accounts.ValidEncString(*key, accounts.MaxEncStringLen) {
			return httpx.BadRequest("Account recovery keys cannot be null or empty during rotation.")
		}
	}
	type devKeys struct{ user, pub string }
	givenDevs := map[string]devKeys{}
	for _, d := range ul.DeviceKeyUnlockData {
		givenDevs[d.DeviceID] = devKeys{d.EncryptedUserKey, d.EncryptedPublicKey}
	}
	var trusted []*model.Device
	for _, d := range devs {
		if !d.IsTrusted() {
			continue
		}
		k, ok := givenDevs[d.ID]
		if !ok {
			return httpx.BadRequest("All existing trusted device keys must be included in the rotation")
		}
		if !accounts.ValidEncString(k.user, accounts.MaxEncStringLen) || !accounts.ValidEncString(k.pub, accounts.MaxEncStringLen) {
			return httpx.BadRequest("Invalid trusted device keys.")
		}
		trusted = append(trusted, d)
	}
	givenPK := map[string]devKeys{}
	for _, p := range ul.PasskeyUnlockData {
		if p.EncryptedUserKey == nil || p.EncryptedPublicKey == nil {
			continue
		}
		givenPK[p.ID] = devKeys{*p.EncryptedUserKey, *p.EncryptedPublicKey}
	}
	for _, p := range pks {
		k, ok := givenPK[p.ID]
		if !ok {
			return httpx.BadRequest("All existing webauthn prf keys must be included in the rotation.")
		}
		if !accounts.ValidEncString(k.user, accounts.MaxEncStringLen) || !accounts.ValidEncString(k.pub, accounts.MaxEncStringLen) {
			return httpx.BadRequest("Invalid WebAuthn prf keys.")
		}
	}
	ua, err := h.userAccess(ctx, u.ID)
	if err != nil {
		return err
	}
	if err := rotationFoldersValid(folders, ciphers, givenCiphers); err != nil {
		return err
	}
	for _, c := range ciphers {
		if err := preCheck(ctx, s, u, c, givenCiphers[c.ID], saveOpts{foldersChecked: true}); err != nil {
			return err
		}
	}

	// ---- write everything in one transaction ----
	if f := afterRotationListing.Load(); f != nil {
		(*f)(u.ID)
	}
	now := h.d.Now()
	// The server-side password hash (hundreds of thousands of PBKDF2
	// rounds) is computed before the transaction: it holds the writer lock.
	pw := &model.User{PasswordIterations: u.PasswordIterations}
	accounts.SetPassword(h.d.Config, pw, mp.MasterKeyAuthenticationHash)
	err = s.Tx(ctx, func(tx *store.Store) error {
		// The listings above were read outside this transaction. Read them
		// again under its write lock and refuse unless the user still has
		// exactly the items the request carries: an item another session
		// created or removed in between would otherwise stay under the old
		// key (or be skipped), unrecoverably. Item writes check the security
		// stamp in their own transaction, so none can land after this commit
		// either (requireStamp).
		cur, err := loadRotationSnapshot(ctx, tx, u.ID)
		if err != nil {
			return err
		}
		if cur.fingerprint() != snap.fingerprint() {
			return httpx.Errorf(http.StatusConflict,
				"The vault changed while the keys were rotated. Sync and try again.")
		}
		ciphers, folders, sendIDs, eas, orgs, pks = cur.ciphers, cur.folders, cur.sendIDs, cur.eas, cur.orgs, cur.pks
		trusted = trusted[:0:0]
		for _, d := range cur.devs {
			if d.IsTrusted() {
				trusted = append(trusted, d)
			}
		}
		// Once for the whole rotation, in its transaction: every item below
		// is written under the stamp the request authenticated with.
		if err := requireStamp(ctx, tx, u); err != nil {
			return err
		}
		if err := rotationFoldersValid(folders, ciphers, givenCiphers); err != nil {
			return err
		}
		for _, f := range folders {
			f.Name, f.UpdatedAt = givenFolders[f.ID], now
		}
		if err := tx.UpdateFolders(ctx, u.ID, folders); err != nil {
			return err
		}
		for _, e := range eas {
			if err := tx.VaultRotateEmergencyKey(ctx, u.ID, e.ID, *givenEA[e.ID], now); err != nil {
				return err
			}
		}
		for _, o := range orgs {
			if err := tx.VaultRotateResetPasswordKey(ctx, u.ID, o.OrgID, *givenOrgs[o.OrgID]); err != nil {
				return err
			}
		}
		for _, d := range trusted {
			k := givenDevs[d.ID]
			if err := tx.VaultRotateDeviceKeys(ctx, u.ID, d.ID, k.user, k.pub, now); err != nil {
				return err
			}
		}
		for _, p := range pks {
			k := givenPK[p.ID]
			if err := tx.RotateWebAuthnKeys(ctx, p.ID, u.ID, k.user, k.pub, now); err != nil {
				return err
			}
		}
		for _, id := range sendIDs {
			if err := tx.VaultRotateSendKey(ctx, u.ID, id, givenSends[id], now); err != nil {
				return err
			}
		}
		ws := make([]cipherWrite, 0, len(ciphers))
		for _, c := range ciphers {
			req := givenCiphers[c.ID]
			if _, err := h.prepareCipher(ctx, tx, ua, u, c, req, saveOpts{stampChecked: true, foldersChecked: true}); err != nil {
				return err
			}
			ws = append(ws, cipherWrite{c: c, req: req})
		}
		if err := h.writeCiphers(ctx, tx, u.ID, ws, false); err != nil {
			return err
		}
		u.PasswordHint = hint
		u.APIKey, u.Salt, u.PasswordIterations, u.PasswordHash = nil, pw.Salt, pw.PasswordIterations, pw.PasswordHash
		u.AKey = mp.MasterKeyEncryptedUserKey
		u.KeyID = req.NewUserKeyID
		u.V2UpgradeToken = nil
		if err := keys.Apply(ctx, tx, u, now); err != nil {
			return err
		}
		// SaveWithNewStamp runs its own Store.Tx; handed the transaction's
		// store it joins this transaction, so stamp, keys and data commit
		// together or not at all.
		dtx := *h.d
		dtx.Store = tx
		return accounts.SaveWithNewStamp(ctx, &dtx, u)
	})
	if err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			return he
		}
		return accounts.SaveError(err)
	}
	// The other sessions hold the old key; the acting device logs itself out.
	h.d.Notifier.Logout(ctx, u.ID, deviceID(r))
	h.d.NotifySecurityChange(ctx, u.Email, app.SecurityKeysRotated)
	return httpx.NoContent(w)
}

// rotationFoldersValid checks the folder of every rotated cipher against the
// user's folders as listed (outside the transaction, then again in it),
// instead of one query per cipher: "Invalid folder" as preCheck answers.
func rotationFoldersValid(folders []*model.Folder, ciphers []*model.Cipher, given map[string]*cipherRequest) error {
	mine := make(map[string]bool, len(folders))
	for _, f := range folders {
		mine[f.ID] = true
	}
	for _, c := range ciphers {
		if req := given[c.ID]; req.FolderID != nil && !mine[*req.FolderID] {
			return httpx.BadRequest("Invalid folder")
		}
	}
	return nil
}

// prfPasskeys returns the user's passkeys that unlock the vault (complete
// PRF key set, model.WebAuthnCredential.PRFEnabled); a rotation must re-wrap
// each of them.
func prfPasskeys(ctx context.Context, s *store.Store, userID string) ([]*model.WebAuthnCredential, error) {
	all, err := s.ListWebAuthnCredentials(ctx, userID)
	if err != nil {
		return nil, err
	}
	var out []*model.WebAuthnCredential
	for _, c := range all {
		if c.PRFEnabled() {
			out = append(out, c)
		}
	}
	return out, nil
}

// rotationSnapshot is everything a key rotation re-encrypts, as it is stored.
type rotationSnapshot struct {
	ciphers []*model.Cipher
	folders []*model.Folder
	sendIDs []string
	eas     []store.VaultRotationEmergency
	orgs    []store.VaultRotationOrg
	devs    []*model.Device
	pks     []*model.WebAuthnCredential
}

func loadRotationSnapshot(ctx context.Context, s *store.Store, userID string) (*rotationSnapshot, error) {
	var (
		sn  rotationSnapshot
		err error
	)
	if sn.ciphers, err = s.ListOwnedCiphers(ctx, userID); err != nil {
		return nil, err
	}
	if sn.folders, err = s.ListFolders(ctx, userID); err != nil {
		return nil, err
	}
	if sn.sendIDs, err = s.VaultSendIDs(ctx, userID); err != nil {
		return nil, err
	}
	if sn.eas, err = s.VaultRotationEmergencies(ctx, userID); err != nil {
		return nil, err
	}
	if sn.orgs, err = s.VaultRotationOrgs(ctx, userID); err != nil {
		return nil, err
	}
	if sn.devs, err = s.ListDevices(ctx, userID); err != nil {
		return nil, err
	}
	if sn.pks, err = prfPasskeys(ctx, s, userID); err != nil {
		return nil, err
	}
	return &sn, nil
}

// fingerprint identifies the set of items of the snapshot: two snapshots
// with the same fingerprint hold the same ciphers, folders, Sends, emergency
// grants, recovery keys, trusted devices and passkeys.
func (sn *rotationSnapshot) fingerprint() string {
	var ids []string
	for _, c := range sn.ciphers {
		ids = append(ids, "cipher:"+c.ID)
	}
	for _, f := range sn.folders {
		ids = append(ids, "folder:"+f.ID)
	}
	for _, id := range sn.sendIDs {
		ids = append(ids, "send:"+id)
	}
	for _, e := range sn.eas {
		ids = append(ids, "emergency:"+e.ID)
	}
	for _, o := range sn.orgs {
		ids = append(ids, "org:"+o.OrgID)
	}
	for _, d := range sn.devs {
		if d.IsTrusted() {
			ids = append(ids, "device:"+d.ID)
		}
	}
	for _, p := range sn.pks {
		ids = append(ids, "passkey:"+p.ID)
	}
	slices.Sort(ids)
	return strings.Join(ids, "\n")
}
