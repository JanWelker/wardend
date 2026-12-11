// Package notify implements the websocket hub at /notifications/hub
// (SignalR over websocket, MessagePack protocol), the anonymous hub for
// login-with-device, and the auth request endpoints (/api/auth-requests).
// It replaces d.Notifier with the hub and installs Hooks.SetAuthRequests.
//
// Mobile push is a separate package (internal/push), which wraps the
// notifier this module installs.
//
// Settings (all optional): WARDEND_WEBSOCKET_ENABLED (default true),
// WARDEND_WS_MAX_CONNECTIONS (10000), WARDEND_WS_MAX_CONNECTIONS_PER_USER
// (20), WARDEND_WS_MAX_ANONYMOUS (10% of the maximum),
// WARDEND_WS_MAX_ANONYMOUS_PER_IP (25), WARDEND_WS_SEND_QUEUE (64),
// WARDEND_WS_REVALIDATE_INTERVAL (2m: how often open connections re-check the
// user's security stamp).
package notify

import (
	"context"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/httpx"
)

// Register adds the notification routes. It runs before every API module,
// so replacing d.Notifier here is seen by all of them.
func Register(r *httpx.Router, d *app.Deps) error {
	rd := config.NewReader(d.Config.Lookup)
	enabled := rd.Bool("WARDEND_WEBSOCKET_ENABLED", true)
	opt := DefaultHubOptions()
	opt.MaxConns = rd.Int("WARDEND_WS_MAX_CONNECTIONS", opt.MaxConns, 1, 1_000_000)
	opt.MaxPerUser = rd.Int("WARDEND_WS_MAX_CONNECTIONS_PER_USER", opt.MaxPerUser, 1, 1000)
	opt.MaxAnonPerIP = rd.Int("WARDEND_WS_MAX_ANONYMOUS_PER_IP", opt.MaxAnonPerIP, 1, 1000)
	opt.MaxAnon = rd.Int("WARDEND_WS_MAX_ANONYMOUS", max(1, opt.MaxConns/10), 1, opt.MaxConns)
	opt.SendQueue = rd.Int("WARDEND_WS_SEND_QUEUE", opt.SendQueue, 1, 10_000)
	opt.Revalidate = rd.Duration("WARDEND_WS_REVALIDATE_INTERVAL", opt.Revalidate, time.Second, time.Hour)
	if err := rd.Err(); err != nil {
		return err
	}

	// connected reports live hub connections of a device; without the hub
	// only the refresh token signal is available.
	connected := func(string, string) bool { return false }
	if enabled {
		// The previous notifier keeps receiving every call (it is the
		// recording no-op by default).
		hub := NewHub(d.Log, opt, d.Notifier, d.Now)
		connected = hub.DeviceConnected
		hub.SetDeviceOwners(func(ctx context.Context, id string) []string {
			us, err := d.Store.DeviceOwners(ctx, id)
			if err != nil {
				d.Log.Warn("notify: resolving device owners", "err", err)
			}
			return us
		})
		d.Notifier = hub
		(&wsAPI{d: d, hub: hub}).register(r)
		d.Jobs.Service("websocket-hub", func(ctx context.Context) {
			<-ctx.Done()
			hub.Close()
		})
	}

	g := &liveGuard{d: d, connected: connected}
	(&authRequestAPI{d: d, live: g, approvals: newApprovalLimiter(d)}).register(r)
	d.Hooks.SetAuthRequests(loginVerifier{d: d, live: g})
	d.Jobs.Every("purge-auth-requests", 5*time.Minute, purgeJob(d))
	return nil
}
