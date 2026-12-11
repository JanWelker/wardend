package app

import (
	"context"
	"errors"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
)

func TestSetOncePanicsOnSecondProvider(t *testing.T) {
	h := NewHooks()
	h.SetTwoFactor(struct{ TwoFactor }{NoTwoFactor{}})
	defer func() {
		if recover() == nil {
			t.Fatal("second SetTwoFactor did not panic")
		}
	}()
	h.SetTwoFactor(struct{ TwoFactor }{NoTwoFactor{}})
}

func TestDefaults(t *testing.T) {
	h := NewHooks()
	ctx := context.Background()
	if ok, _ := h.TwoFactor().Enabled(ctx, "u"); ok {
		t.Fatal("default 2FA enabled")
	}
	if orgs, _ := h.ProfileOrgs().ProfileOrganizations(ctx, "u"); orgs == nil || len(orgs) != 0 {
		t.Fatal("default orgs not empty slice")
	}
	if ok, _ := h.Policies().Applies(ctx, "u", PolicyDisableSend); ok {
		t.Fatal("default policy applies")
	}
	if p, _ := h.Policies().MasterPasswordPolicy(ctx, "u"); p["object"] != "masterPasswordPolicy" {
		t.Fatal("default master password policy shape")
	}
	if err := h.AuthRequests().VerifyLogin(ctx, "u", "r", "c", "d", netipZero); !errors.Is(err, ErrAuthRequestInvalid) {
		t.Fatal("default auth requests accept")
	}
	if ok, _ := h.RegistrationAllowed(ctx, "x@y.z", true); ok {
		t.Fatal("default registration allowed")
	}
}

func TestLifecycleHooks(t *testing.T) {
	h := NewHooks()
	ctx := context.Background()
	h.OnRegistrationAllowed(func(context.Context, string, bool) (bool, error) { return false, nil })
	h.OnRegistrationAllowed(func(_ context.Context, e string, _ bool) (bool, error) { return e == "ok@x.y", nil })
	if ok, _ := h.RegistrationAllowed(ctx, "ok@x.y", false); !ok {
		t.Fatal("any-true not honoured")
	}
	var calls int
	h.OnAfterRegister(func(context.Context, *model.User, RegistrationInfo) error { calls++; return errors.New("a") })
	h.OnAfterRegister(func(context.Context, *model.User, RegistrationInfo) error { calls++; return nil })
	if err := h.AfterRegister(ctx, &model.User{}, RegistrationInfo{}); err == nil || calls != 2 {
		t.Fatalf("after register: %v %d", err, calls)
	}
	stop := errors.New("last owner")
	h.OnBeforeUserDelete(func(context.Context, *storeT, *model.User) error { return stop })
	h.OnBeforeUserDelete(func(context.Context, *storeT, *model.User) error { t.Fatal("ran after error"); return nil })
	collected := 0
	h.OnUserDeleteCleanup(func(context.Context, *storeT, *model.User) (func(), error) {
		collected++
		return func() {}, nil
	})
	if _, err := h.BeforeUserDelete(ctx, nil, &model.User{}); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if collected != 0 {
		t.Fatal("a collector ran although a refusing hook failed")
	}
}

func TestGrantRegistration(t *testing.T) {
	h := NewHooks()
	h.RegisterGrant("send_access", nil)
	if _, ok := h.Grant("send_access"); !ok {
		t.Fatal("grant missing")
	}
	for _, g := range []string{"password", "send_access"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("RegisterGrant(%s) did not panic", g)
				}
			}()
			h.RegisterGrant(g, nil)
		}()
	}
}
