package vault_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/vault"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
	"github.com/JanWelker/wardend/internal/testutil"
)

const rotatePath = "/api/accounts/key-management/rotate-user-account-keys"

// rotationBody is a complete rotation request for the given ciphers and
// folders to newKey.
func rotationBody(alice *testutil.Client, newKey testutil.SymmetricKey, ciphers, folders []string) map[string]any {
	cs := []any{}
	for _, id := range ciphers {
		cs = append(cs, map[string]any{"id": id, "type": 1, "name": newKey.EncryptString("rotated"),
			"login": map[string]any{"password": newKey.EncryptString("secret")}})
	}
	fs := []any{}
	for _, id := range folders {
		fs = append(fs, map[string]any{"id": id, "name": newKey.EncryptString("folder")})
	}
	return map[string]any{
		"oldMasterKeyAuthenticationHash": alice.PasswordHash(),
		"accountUnlockData": map[string]any{
			"masterPasswordUnlockData": map[string]any{
				"kdfType": 0, "iterations": testutil.ClientKDFIter, "email": alice.Email,
				"masterKeyAuthenticationHash": alice.PasswordHash(),
				"masterKeyEncryptedUserKey":   alice.StretchedKey.Encrypt(newKey.Bytes()),
			},
			"emergencyAccessUnlockData": []any{}, "organizationAccountRecoveryUnlockData": []any{},
			"passkeyUnlockData": []any{}, "deviceKeyUnlockData": []any{},
		},
		"accountKeys": map[string]any{
			"userKeyEncryptedAccountPrivateKey": newKey.Encrypt(testutil.PrivateKeyDER(alice.RSA)),
			"accountPublicKey":                  alice.PublicKey,
		},
		"accountData": map[string]any{"ciphers": cs, "folders": fs, "sends": []any{}},
	}
}

// An item another session creates (or removes) after the rotation listed the
// vault but before its transaction must make the rotation fail: the item
// would stay under the old key, unreadable after the commit. The "other
// session" acts in the window between the listing and the transaction.
func TestKeyRotationRefusesVaultChangedMeanwhile(t *testing.T) {
	cases := []struct {
		name string
		act  func(t *testing.T, s *store.Store, userID, cipherID string)
	}{
		{"cipher created", func(t *testing.T, s *store.Store, userID, _ string) {
			t.Helper()
			now := time.Now().UTC()
			c := &model.Cipher{ID: crypto.NewUUID(), CreatedAt: now, UpdatedAt: now, UserID: &userID, Type: 1, Name: "2.a|b|c"}
			if err := s.CreateCipher(context.Background(), c); err != nil {
				t.Error(err)
			}
		}},
		{"folder created", func(t *testing.T, s *store.Store, userID, _ string) {
			t.Helper()
			now := time.Now().UTC()
			f := &model.Folder{ID: crypto.NewUUID(), CreatedAt: now, UpdatedAt: now, UserID: userID, Name: "2.a|b|c"}
			if err := s.CreateFolder(context.Background(), f); err != nil {
				t.Error(err)
			}
		}},
		{"send created", func(t *testing.T, s *store.Store, userID, _ string) {
			t.Helper()
			now := time.Now().UTC()
			sd := &model.Send{ID: crypto.NewUUID(), UserID: userID, Name: "2.a|b|c", Data: "{}", AKey: "2.a|b|c",
				CreationDate: now, RevisionDate: now, DeletionDate: now.Add(time.Hour)}
			if err := s.CreateSend(context.Background(), sd); err != nil {
				t.Error(err)
			}
		}},
		{"cipher deleted", func(t *testing.T, s *store.Store, _, cipherID string) {
			t.Helper()
			if err := s.DeleteCipher(context.Background(), cipherID); err != nil {
				t.Error(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := testutil.NewServer(t)
			alice := srv.NewUser("alice@example.com")
			c1 := createCipher(t, alice, "one")["id"].(string)
			c2 := createCipher(t, alice, "two")["id"].(string)
			body := rotationBody(alice, testutil.NewSymmetricKey(), []string{c1, c2}, nil)
			before, err := srv.Deps.Store.GetUser(context.Background(), alice.UserID)
			if err != nil {
				t.Fatal(err)
			}

			vault.SetAfterRotationListing(func(userID string) {
				if userID == alice.UserID {
					tc.act(t, srv.Deps.Store, userID, c2)
				}
			})
			t.Cleanup(func() { vault.SetAfterRotationListing(nil) })

			if st, msg := alice.ErrorMessage("POST", rotatePath, body); st != http.StatusConflict {
				t.Fatalf("rotation: %d %s, want 409", st, msg)
			}
			// Nothing was rotated: the session and the old key still work.
			ciphers := syncCiphers(t, alice)
			for id, c := range ciphers {
				if n, err := alice.UserKey.DecryptString(c["name"].(string)); tc.name != "cipher created" && (err != nil || n == "rotated") {
					t.Errorf("cipher %s changed by a refused rotation: %q %v", id, n, err)
				}
			}
			u, err := srv.Deps.Store.GetUser(context.Background(), alice.UserID)
			if err != nil {
				t.Fatal(err)
			}
			if u.AKey != before.AKey || u.SecurityStamp != before.SecurityStamp {
				t.Error("user key changed by a refused rotation")
			}
		})
	}
}

// A write by a session that authenticated before a rotation finished must
// not land after it: the item would be encrypted with the old user key.
// beforeStampCheck changes the stamp inside the write transaction, which is
// what a rotation committing between authentication and the write does.
func TestOwnItemWritesRefuseChangedSecurityStamp(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	cid := createCipher(t, alice, "one")["id"].(string)
	var f map[string]any
	alice.MustPostJSON("/api/folders", map[string]any{"name": alice.UserKey.EncryptString("folder")}, &f)
	fid := f["id"].(string)

	vault.SetBeforeStampCheck(func(tx *store.Store, userID string) {
		if userID != alice.UserID {
			return
		}
		ctx := context.Background()
		u, err := tx.GetUser(ctx, userID)
		if err == nil {
			u.SecurityStamp = crypto.NewUUID()
			err = tx.UpdateUser(ctx, u)
		}
		if err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(func() { vault.SetBeforeStampCheck(nil) })

	update := loginBody(alice, "changed")
	update["id"] = cid
	for _, r := range []struct {
		name, method, path string
		body               any
	}{
		{"create cipher", "POST", "/api/ciphers", loginBody(alice, "new")},
		{"update cipher", "PUT", "/api/ciphers/" + cid, update},
		{"create folder", "POST", "/api/folders", map[string]any{"name": alice.UserKey.EncryptString("new")}},
		{"update folder", "PUT", "/api/folders/" + fid, map[string]any{"name": alice.UserKey.EncryptString("changed")}},
		{"import", "POST", "/api/ciphers/import", map[string]any{
			"ciphers": []any{loginBody(alice, "imported")}, "folders": []any{}, "folderRelationships": []any{}}},
	} {
		if st := status(alice, r.method, r.path, r.body); st != http.StatusUnauthorized {
			t.Errorf("%s with a changed stamp: %d, want 401", r.name, st)
		}
	}
	vault.SetBeforeStampCheck(nil)

	// Every write rolled back: one cipher, one folder, the old names.
	var sync struct {
		Ciphers []map[string]any `json:"ciphers"`
		Folders []map[string]any `json:"folders"`
	}
	alice.MustGetJSON("/api/sync?excludeDomains=true", &sync)
	if len(sync.Ciphers) != 1 || len(sync.Folders) != 1 {
		t.Fatalf("vault after refused writes: %d ciphers, %d folders", len(sync.Ciphers), len(sync.Folders))
	}
	if n, _ := alice.UserKey.DecryptString(sync.Ciphers[0]["name"].(string)); n != "one" {
		t.Errorf("cipher name %q", n)
	}
	if n, _ := alice.UserKey.DecryptString(sync.Folders[0]["name"].(string)); n != "folder" {
		t.Errorf("folder name %q", n)
	}
}

func status(c *testutil.Client, method, path string, body any) int {
	resp := c.Do(method, path, body)
	resp.Body.Close()
	return resp.StatusCode
}
