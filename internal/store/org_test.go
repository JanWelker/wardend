package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

func TestMembershipsScopedToOrg(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := newUser("m@example.com")
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	a := &model.Organization{ID: crypto.NewUUID(), Name: "A", BillingEmail: "a@example.com"}
	b := &model.Organization{ID: crypto.NewUUID(), Name: "B", BillingEmail: "b@example.com"}
	for _, o := range []*model.Organization{a, b} {
		if err := s.CreateOrganization(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	m := &model.Membership{ID: crypto.NewUUID(), UserID: u.ID, OrgID: b.ID, AKey: "4.k", Status: model.MembershipConfirmed,
		Type: model.MembershipUser}
	if err := s.CreateMembership(ctx, m); err != nil {
		t.Fatal(err)
	}
	// Lookups and writes through another org's id miss.
	if _, err := s.GetMembership(ctx, m.ID, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetMembership via other org: %v", err)
	}
	if ok, _ := s.RevokeMembership(ctx, m.ID, a.ID, model.MembershipConfirmed, model.MembershipUser); ok {
		t.Error("revoked via other org")
	}
	if err := s.DeleteMembership(ctx, m.ID, a.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.GetMembership(ctx, m.ID, b.ID); err != nil {
		t.Fatalf("deleted via other org: %v", err)
	}
	// A group of org A can't take a member of org B.
	g := &model.Group{ID: crypto.NewUUID(), OrgID: a.ID, Name: "g", CreationDate: now, RevisionDate: now}
	if err := s.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := s.AddGroupMember(ctx, g.ID, m.ID); err != nil {
		t.Fatal(err)
	}
	if ids, _ := s.ListGroupMemberIDs(ctx, g.ID); len(ids) != 0 {
		t.Errorf("cross-org group member added: %v", ids)
	}
	// Revoke keeps the previous status for restore.
	if ok, err := s.RevokeMembership(ctx, m.ID, b.ID, model.MembershipConfirmed, model.MembershipUser); !ok || err != nil {
		t.Fatalf("revoke: %v %v", ok, err)
	}
	if st, err := s.RestoredStatus(ctx, m.ID, b.ID); err != nil || st != model.MembershipConfirmed {
		t.Errorf("restored status %d %v", st, err)
	}
}
