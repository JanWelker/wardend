package orgs_test

import (
	"errors"
	"testing"

	"github.com/JanWelker/wardend/internal/api/orgs"
	"github.com/JanWelker/wardend/internal/storage"
)

// Deleting an organization removes the attachment files of its ciphers only
// after the transaction committed: a failure after the files were marked
// keeps them, with the organization.
func TestDeleteOrgFilesFollowCommit(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	o := e.newOrg(owner)
	cid := e.orgItem(owner, o, e.newCollection(owner, o, nil))
	name := cid + "/" + owner.UploadAttachment(cid, o.Key, "f.txt", []byte("bytes"))
	has := func() bool {
		_, err := e.Deps.Files.Size(storage.Attachments, name)
		return err == nil
	}
	markers := func() int {
		l, err := e.Deps.Files.ListRemovals(storage.Attachments)
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}
	pw := map[string]any{"masterPasswordHash": owner.PasswordHash()}

	orgs.SetAfterOrgFilesMarked(t, func() error { return errors.New("injected") })
	if st := status(owner, "DELETE", o.path(""), pw); st/100 == 2 {
		t.Fatalf("delete succeeded despite the injected failure: %d", st)
	}
	if _, err := e.Deps.Store.GetOrganization(t.Context(), o.ID); err != nil {
		t.Fatalf("organization gone after a failed delete: %v", err)
	}
	if !has() {
		t.Fatal("attachment file lost although the organization still exists")
	}
	if n := markers(); n != 0 {
		t.Fatalf("%d removal markers left after a failed delete", n)
	}

	orgs.SetAfterOrgFilesMarked(t, func() error { return nil })
	if st := status(owner, "DELETE", o.path(""), pw); st != 200 {
		t.Fatalf("delete: %d", st)
	}
	if has() {
		t.Fatal("attachment file kept after the organization was deleted")
	}
	if n := markers(); n != 0 {
		t.Fatalf("%d removal markers left after the removal", n)
	}
}
