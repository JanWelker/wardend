package admin_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/JanWelker/wardend/internal/app"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// failingMailer answers like an SMTP server that echoes the recipient.
type failingMailer struct{ app.Mailer }

func (failingMailer) SendTest(_ context.Context, to string) error {
	return errors.New("550 <" + to + "> unknown mailbox")
}

// The log line of a failed test mail names the failure but not the recipient
// the SMTP server echoed.
func TestSMTPTestFailureLogHoldsNoAddress(t *testing.T) {
	srv := newSrv(t, withMail)
	var buf lockedBuf
	srv.Deps.Log = slog.New(slog.NewTextHandler(&buf, nil))
	srv.Deps.Mailer = failingMailer{srv.Deps.Mailer}
	b := newBrowser(t, srv)
	b.mustLogin()
	csrf := b.pageCSRF()
	resp, _ := b.post("/admin/test/smtp", csrf, url.Values{"email": {"marker-ops@example.com"}})
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("test smtp: %d", resp.StatusCode)
	}
	out := buf.String()
	if !strings.Contains(out, "admin test mail failed") || !strings.Contains(out, "unknown mailbox") {
		t.Fatalf("failure not logged:\n%s", out)
	}
	if strings.Contains(out, "marker-ops@example.com") {
		t.Fatalf("recipient address in the log:\n%s", out)
	}
}
