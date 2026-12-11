package identity_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/clock"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/server"
	"github.com/JanWelker/wardend/internal/testutil"
)

// failingDeviceMailer fails the new-device mail while fail is set, as the
// SMTP mailer does when its queue is full.
type failingDeviceMailer struct {
	*app.RecordingMailer
	fail atomic.Bool
}

func (m *failingDeviceMailer) SendNewDeviceLoggedIn(ctx context.Context, to, ip string, at time.Time, name string, typ int) error {
	if m.fail.Load() {
		return errors.New("mail: queue full")
	}
	return m.RecordingMailer.SendNewDeviceLoggedIn(ctx, to, ip, at, name, typ)
}

func newDeviceMailServer(t *testing.T, require bool) (*testutil.Server, *failingDeviceMailer) {
	t.Helper()
	cfg := testutil.TestConfig(t)
	cfg.SMTP.Host, cfg.SMTP.From = "smtp.invalid", "wardend@example.com"
	cfg.RequireDeviceEmail = require
	rec := &app.RecordingMailer{}
	mailer := &failingDeviceMailer{RecordingMailer: rec}
	clk := clock.NewFake(testutil.Epoch)
	notifier := &app.RecordingNotifier{}
	srvApp, err := server.New(context.Background(), cfg, server.Options{
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: clk, Mailer: mailer, Notifier: notifier})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srvApp.Handler)
	t.Cleanup(func() { hs.Close(); srvApp.Close() })
	return &testutil.Server{Server: hs, T: t, Deps: srvApp.Deps, Config: cfg, Mailer: rec, Notifier: notifier, Clock: clk, App: srvApp}, mailer
}

func countNewDeviceMails(rec *app.RecordingMailer, to string) int {
	n := 0
	for _, m := range rec.Sent() {
		if m.Kind == "NewDeviceLoggedIn" && m.To == to {
			n++
		}
	}
	return n
}

// With RequireDeviceEmail a login from a new device must not leave the device
// behind when the mail could not be queued: the retry is still a new device,
// and tokens are issued only together with the mail.
func TestRequireDeviceEmailMailFailureLeavesNoKnownDevice(t *testing.T) {
	srv, mailer := newDeviceMailServer(t, true)
	alice := srv.NewUser("alice@example.com")
	base := countNewDeviceMails(srv.Mailer, alice.Email)

	mailer.fail.Store(true)
	c := srv.NewClient("alice@example.com")
	c.DeviceID = crypto.NewUUID()
	for i := 0; i < 2; i++ {
		if st, out := c.Token(c.LoginForm()); st == http.StatusOK {
			t.Fatalf("attempt %d from a new device got tokens without a mail: %v", i, out)
		}
	}
	if got := countNewDeviceMails(srv.Mailer, alice.Email); got != base {
		t.Fatalf("mails after failures = %d, want %d", got, base)
	}

	// The mail works again: the login succeeds and is announced once.
	mailer.fail.Store(false)
	if st, out := c.Token(c.LoginForm()); st != http.StatusOK || out["access_token"] == nil {
		t.Fatalf("login after the mail recovered: %d %v", st, out)
	}
	if got := countNewDeviceMails(srv.Mailer, alice.Email); got != base+1 {
		t.Fatalf("mails = %d, want %d", got, base+1)
	}
	// Now the device is known: no second mail, even if the mailer fails.
	mailer.fail.Store(true)
	if st, out := c.Token(c.LoginForm()); st != http.StatusOK || out["access_token"] == nil {
		t.Fatalf("known device login: %d %v", st, out)
	}
	if got := countNewDeviceMails(srv.Mailer, alice.Email); got != base+1 {
		t.Fatalf("known device sent a mail: %d", got)
	}
}

// Without RequireDeviceEmail a mail failure is only logged and the login goes
// through; the device is known afterwards.
func TestDeviceEmailFailureIgnoredWhenNotRequired(t *testing.T) {
	srv, mailer := newDeviceMailServer(t, false)
	alice := srv.NewUser("alice@example.com")
	base := countNewDeviceMails(srv.Mailer, alice.Email)

	mailer.fail.Store(true)
	c := srv.NewClient("alice@example.com")
	c.DeviceID = crypto.NewUUID()
	if st, out := c.Token(c.LoginForm()); st != http.StatusOK || out["access_token"] == nil {
		t.Fatalf("login with failing mail: %d %v", st, out)
	}
	mailer.fail.Store(false)
	if st, _ := c.Token(c.LoginForm()); st != http.StatusOK {
		t.Fatalf("second login: %d", st)
	}
	if got := countNewDeviceMails(srv.Mailer, alice.Email); got != base {
		t.Fatalf("mails = %d, want %d", got, base)
	}
}
