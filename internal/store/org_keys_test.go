package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Two requests that both loaded an organization without keys before either
// wrote must not both set them: the guard is part of the UPDATE, not a check
// on the loaded row.
func TestSetOrganizationKeysOnce(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	o := &model.Organization{ID: crypto.NewUUID(), Name: "A", BillingEmail: "a@example.com"}
	if err := s.CreateOrganization(ctx, o); err != nil {
		t.Fatal(err)
	}
	// Both requests hold the same stale, key-less copy.
	first, err := s.GetOrganization(ctx, o.ID)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.GetOrganization(ctx, o.ID)
	if err != nil {
		t.Fatal(err)
	}
	if first.PrivateKey != nil || second.PublicKey != nil {
		t.Fatal("organization starts with keys")
	}
	if err := s.SetOrganizationKeys(ctx, o.ID, "2.priv1", "pub1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetOrganizationKeys(ctx, o.ID, "2.priv2", "pub2"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second key pair: %v, want ErrConflict", err)
	}
	// A save of the stale copy must not revert or clear the key pair either.
	second.Name = "Renamed"
	if err := s.UpdateOrganization(ctx, second); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetOrganization(ctx, o.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "Renamed" || got.PrivateKey == nil || *got.PrivateKey != "2.priv1" || *got.PublicKey != "pub1" {
		t.Errorf("organization after stale save: %+v", got)
	}
}
