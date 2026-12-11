package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// A completed login is stored once per provider state, and its code is
// redeemed once; a redeemed row keeps the state used until it is purged.
func TestSSOAuthSingleUse(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	rt := "sealed-refresh"
	a := &model.SSOAuth{StateHash: crypto.HashToken("state"), CodeHash: crypto.HashToken("code"), ClientID: "web",
		RedirectURI: "https://vault.example.com/sso-connector.html", ClientState: "cs", ClientChallenge: "cc",
		Issuer: "https://idp.example.com/", Subject: "sub", Email: "a@example.com", Name: "A",
		ProviderRefreshSealed: &rt, CreatedAt: now}
	if err := s.CreateSSOAuth(ctx, a); err != nil {
		t.Fatal(err)
	}
	b := *a
	b.CodeHash = crypto.HashToken("other code")
	if err := s.CreateSSOAuth(ctx, &b); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second row for the same state: %v", err)
	}
	got, err := s.GetSSOAuthByCode(ctx, a.CodeHash, now.Add(-time.Minute))
	if err != nil || got.Subject != "sub" || got.ProviderRefreshSealed == nil || *got.ProviderRefreshSealed != rt {
		t.Fatalf("get: %+v %v", got, err)
	}
	if _, err := s.GetSSOAuthByCode(ctx, a.CodeHash, now.Add(time.Minute)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}
	if ok, err := s.TakeSSOAuth(ctx, a.CodeHash, now); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ok, err := s.TakeSSOAuth(ctx, a.CodeHash, now); err != nil || ok {
		t.Fatalf("taken twice: %v %v", ok, err)
	}
	if _, err := s.GetSSOAuthByCode(ctx, a.CodeHash, now.Add(-time.Minute)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("redeemed code still found: %v", err)
	}
	if err := s.CreateSSOAuth(ctx, &b); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("state reusable after redemption: %v", err)
	}
	if n, err := s.PurgeSSOAuth(ctx, now.Add(time.Second)); err != nil || n != 1 {
		t.Fatalf("purge: %d %v", n, err)
	}
}
