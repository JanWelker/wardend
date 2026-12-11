package sso

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/clock"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Refresh implements app.SSOSessions: it runs on wardend's refresh grant of
// an SSO chain. The identity link must still exist (an admin unlink ends
// the sessions). With WARDEND_SSO_AUTH_ONLY_NOT_SESSION=false the provider
// must also still accept the session: its refresh token is used (and a
// rotated one stored), or without one the access token must be unexpired
// and accepted by userinfo, as vaultwarden.
func (h *handler) Refresh(ctx context.Context, u *model.User, dev *model.Device) error {
	if !h.enabled() {
		return errors.New("sso disabled")
	}
	d := h.d
	if _, err := d.Store.GetSSOIdentityByUser(ctx, u.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errors.New("the account is no longer linked to an SSO identity")
		}
		return fmt.Errorf("%w: %w", app.ErrSSOUnavailable, err)
	}
	if d.Config.SSO.AuthOnlyNotSession {
		return nil
	}
	s, err := d.Store.GetSSOSession(ctx, dev.ID, u.ID)
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("no provider session for this device")
	}
	if err != nil {
		return fmt.Errorf("%w: %w", app.ErrSSOUnavailable, err)
	}
	aad := sessionAAD(dev.ID, u.ID)
	open := func(v *string) (string, error) {
		b, err := crypto.Open(d.CodeKey, crypto.PurposeSSOToken, *v, aad)
		return string(b), err
	}
	m, err := h.p.metadata(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", app.ErrSSOUnavailable, err)
	}
	if s.ProviderRefreshSealed != nil {
		rt, err := open(s.ProviderRefreshSealed)
		if err != nil {
			return errors.New("provider refresh token unreadable")
		}
		tok, err := h.r.do(rt, func() (*tokenResponse, error) { return h.p.refresh(ctx, m, rt) })
		if err != nil {
			return providerErr(err)
		}
		next := &model.SSOSession{DeviceID: dev.ID, UserID: u.ID, UpdatedAt: d.Now()}
		newRT := tok.RefreshToken
		if newRT == "" {
			newRT = rt // the provider does not rotate
		}
		sr := crypto.Seal(d.CodeKey, crypto.PurposeSSOToken, []byte(newRT), aad)
		sa := crypto.Seal(d.CodeKey, crypto.PurposeSSOToken, []byte(tok.AccessToken), aad)
		next.ProviderRefreshSealed, next.ProviderAccessSealed = &sr, &sa
		if _, err := d.Store.RotateSSOSession(ctx, next, *s.ProviderRefreshSealed); err != nil {
			d.Log.Error("sso: storing the refreshed provider session", "user", u.ID, "err", err)
		}
		return nil
	}
	if s.ProviderAccessSealed == nil || s.ProviderAccessExpiresAt == nil || !d.Now().Before(*s.ProviderAccessExpiresAt) {
		return errors.New("the provider access token expired and there is no provider refresh token")
	}
	at, err := open(s.ProviderAccessSealed)
	if err != nil {
		return errors.New("provider access token unreadable")
	}
	if _, err := h.p.userinfo(ctx, m, at); err != nil {
		return providerErr(err)
	}
	return nil
}

func providerErr(err error) error {
	if errors.Is(err, errRejected) {
		return err
	}
	return fmt.Errorf("%w: %w", app.ErrSSOUnavailable, err)
}

// refresher shares one provider refresh between concurrent and closely
// following wardend refreshes with the same provider refresh token (two
// client processes, a retry): a provider that rotates refresh tokens would
// otherwise see the old one twice and may revoke the whole session. The
// result is kept for refreshShare, like vaultwarden's refresh cache.
type refresher struct {
	clk   clock.Clock
	mu    sync.Mutex
	calls map[string]*refreshCall
}

type refreshCall struct {
	done chan struct{}
	tok  *tokenResponse
	err  error
	at   time.Time
}

const (
	refreshShare    = 30 * time.Second
	maxRefreshCalls = 1000
)

func newRefresher(clk clock.Clock) *refresher {
	return &refresher{clk: clk, calls: map[string]*refreshCall{}}
}

func (r *refresher) do(token string, fn func() (*tokenResponse, error)) (*tokenResponse, error) {
	key := crypto.HashToken(token)
	now := r.clk.Now()
	r.mu.Lock()
	if c, ok := r.calls[key]; ok && now.Sub(c.at) < refreshShare {
		r.mu.Unlock()
		<-c.done
		return c.tok, c.err
	}
	if len(r.calls) >= maxRefreshCalls {
		for k, c := range r.calls {
			if now.Sub(c.at) >= refreshShare {
				select {
				case <-c.done:
					delete(r.calls, k)
				default:
				}
			}
		}
	}
	c := &refreshCall{done: make(chan struct{}), at: now}
	r.calls[key] = c
	r.mu.Unlock()
	c.tok, c.err = fn()
	close(c.done)
	if c.err != nil {
		// Only a success is shared afterwards: an outage must not outlast
		// itself, and a refusal is refused again by the provider anyway.
		r.mu.Lock()
		if r.calls[key] == c {
			delete(r.calls, key)
		}
		r.mu.Unlock()
	}
	return c.tok, c.err
}
