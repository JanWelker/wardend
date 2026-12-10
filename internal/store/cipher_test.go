package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

func vaultFixture(t *testing.T) (s *store.Store, a, b *model.User) {
	t.Helper()
	s = newStore(t)
	ctx := context.Background()
	a, b = newUser("a@example.com"), newUser("b@example.com")
	for _, u := range []*model.User{a, b} {
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	return s, a, b
}

func personalCipher(t *testing.T, s *store.Store, u *model.User) *model.Cipher {
	t.Helper()
	uid := u.ID
	c := &model.Cipher{ID: crypto.NewUUID(), CreatedAt: now, UpdatedAt: now, UserID: &uid, Type: 1, Name: "2.n", Data: "{}"}
	if err := s.CreateCipher(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCipherFolderFavoriteArchive(t *testing.T) {
	s, a, b := vaultFixture(t)
	ctx := context.Background()
	c := personalCipher(t, s, a)

	fa := &model.Folder{ID: crypto.NewUUID(), CreatedAt: now, UpdatedAt: now, UserID: a.ID, Name: "2.f"}
	fb := &model.Folder{ID: crypto.NewUUID(), CreatedAt: now, UpdatedAt: now, UserID: b.ID, Name: "2.f"}
	for _, f := range []*model.Folder{fa, fb} {
		if err := s.CreateFolder(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.GetFolder(ctx, fa.ID, b.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-user folder get: %v", err)
	}
	if err := s.DeleteFolder(ctx, fa.ID, b.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-user folder delete: %v", err)
	}
	// A link to another user's folder is never written.
	s.SetCipherFolder(ctx, c.ID, a.ID, fb.ID)
	if f, _ := s.GetCipherFolder(ctx, c.ID, a.ID); f != "" {
		t.Fatalf("linked to foreign folder: %q", f)
	}
	if err := s.SetCipherFolder(ctx, c.ID, a.ID, fa.ID); err != nil {
		t.Fatal(err)
	}
	if f, _ := s.GetCipherFolder(ctx, c.ID, a.ID); f != fa.ID {
		t.Fatalf("folder: %q", f)
	}
	if err := s.SetFavorite(ctx, c.ID, a.ID, true); err != nil {
		t.Fatal(err)
	}
	if fav, _ := s.IsFavorite(ctx, c.ID, a.ID); !fav {
		t.Fatal("favorite lost")
	}
	if fav, _ := s.IsFavorite(ctx, c.ID, b.ID); fav {
		t.Fatal("favorite is per user")
	}
	if err := s.SetArchived(ctx, c.ID, a.ID, &now); err != nil {
		t.Fatal(err)
	}
	if at, _ := s.GetArchivedAt(ctx, c.ID, a.ID); at == nil {
		t.Fatal("archive lost")
	}
	if err := s.SetArchived(ctx, c.ID, a.ID, nil); err != nil {
		t.Fatal(err)
	}
	if at, _ := s.GetArchivedAt(ctx, c.ID, a.ID); at != nil {
		t.Fatal("unarchive")
	}
	if n, err := s.DeleteAllFolders(ctx, a.ID); err != nil || n != 1 {
		t.Fatalf("delete all: %d %v", n, err)
	}
	if _, err := s.GetFolder(ctx, fb.ID, b.ID); err != nil {
		t.Fatal("other user's folder deleted")
	}
	if err := s.DeleteCipher(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetCipher(ctx, c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}

func TestAttachmentStore(t *testing.T) {
	s, a, b := vaultFixture(t)
	ctx := context.Background()
	ca, cb := personalCipher(t, s, a), personalCipher(t, s, b)
	k := "2.k"
	at := &model.Attachment{ID: "abc", CipherID: ca.ID, FileName: "2.f", FileSize: 10, AKey: &k}
	if err := s.CreateAttachment(ctx, at); err != nil {
		t.Fatal(err)
	}
	s.CreateAttachment(ctx, &model.Attachment{ID: "def", CipherID: cb.ID, FileName: "2.f", FileSize: 7})
	if _, err := s.GetAttachment(ctx, "abc", cb.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("attachment through other cipher: %v", err)
	}
	if n, _ := s.AttachmentSizeByUser(ctx, a.ID); n != 10 {
		t.Fatalf("size: %d", n)
	}
	if err := s.DeleteAttachment(ctx, "abc", cb.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete through other cipher: %v", err)
	}
	list, _ := s.ListAttachmentsForUserAndOrgs(ctx, a.ID, nil)
	if len(list) != 1 || list[0].ID != "abc" {
		t.Fatalf("list: %v", list)
	}
}

func TestVaultAccessQueries(t *testing.T) {
	s, a, b := vaultFixture(t)
	ctx := context.Background()
	db := s.DB()
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	mustExec(`INSERT INTO organizations (uuid, name, billing_email) VALUES ('o1','o','x'), ('o2','o','x')`)
	mustExec(`INSERT INTO users_organizations (uuid, user_uuid, org_uuid, status, atype) VALUES ('m1', ?, 'o1', 2, 2), ('m2', ?, 'o1', 1, 2)`, a.ID, b.ID)
	mustExec(`INSERT INTO collections (uuid, org_uuid, name) VALUES ('c1','o1','c'), ('c2','o2','c')`)
	mustExec(`INSERT INTO users_collections (user_uuid, collection_uuid, read_only) VALUES (?, 'c1', 1), (?, 'c2', 0), (?, 'c1', 0)`, a.ID, a.ID, b.ID)

	ms, _ := s.VaultConfirmedMemberships(ctx, a.ID)
	if len(ms) != 1 || ms[0].OrgID != "o1" {
		t.Fatalf("memberships: %v", ms)
	}
	if ms, _ := s.VaultConfirmedMemberships(ctx, b.ID); len(ms) != 0 {
		t.Fatal("accepted (unconfirmed) membership counted")
	}
	// c2 belongs to an organization a is not a member of: no grant.
	gs, _ := s.VaultUserGrants(ctx, a.ID)
	if len(gs) != 1 || gs[0].CollectionID != "c1" || !gs[0].ReadOnly {
		t.Fatalf("grants: %+v", gs)
	}
	if gs, _ := s.VaultUserGrants(ctx, b.ID); len(gs) != 0 {
		t.Fatal("grant of unconfirmed member")
	}
	if _, err := s.VaultGetCollection(ctx, "c2", "o1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("collection of other org: %v", err)
	}
	// A collection link to a collection of another org is not reported.
	o1 := "o1"
	c := &model.Cipher{ID: crypto.NewUUID(), CreatedAt: now, UpdatedAt: now, OrgID: &o1, Type: 1, Name: "2.n", Data: "{}"}
	s.CreateCipher(ctx, c)
	mustExec(`INSERT INTO ciphers_collections (cipher_uuid, collection_uuid) VALUES (?, 'c1'), (?, 'c2')`, c.ID, c.ID)
	links, _ := s.CollectionsOfCipher(ctx, c.ID)
	if len(links) != 1 || links[0].CollectionID != "c1" {
		t.Fatalf("links: %+v", links)
	}
}
