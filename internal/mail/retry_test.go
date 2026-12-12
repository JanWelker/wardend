package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
)

func retrySettings(f *fakeSMTP, attempts int, backoff time.Duration) Settings {
	s := baseSettings(f, "off")
	s.RetryAttempts, s.RetryBackoff = attempts, backoff
	return s
}

// logBuf collects the mailer's log. Every way a delivery can end (final
// failure, too old, dropped retry) writes one line, so a test that must show
// "nothing more happens" waits for that line instead of sleeping.
type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) has(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(l.b.String(), sub)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newRetryMailer(t *testing.T, s Settings, now func() time.Time) *Mailer {
	t.Helper()
	m, _ := newLoggedMailer(t, s, now)
	return m
}

func newLoggedMailer(t *testing.T, s Settings, now func() time.Time) (*Mailer, *logBuf) {
	t.Helper()
	lb := &logBuf{}
	m, err := New(s, slog.New(slog.NewTextHandler(lb, nil)), now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	return m, lb
}

func (m *Mailer) pendingRetries() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.retries)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A 4xx reply (greylisting) is retried and the mail is delivered once.
func TestRetryAfter4xx(t *testing.T) {
	f := newFake(t, nil, false, false)
	f.setRcptReply(func(n int) string {
		if n <= 2 {
			return "451 4.7.1 try again later"
		}
		return ""
	})
	m, lb := newLoggedMailer(t, retrySettings(f, 4, 10*time.Millisecond), nil)
	if err := m.SendWelcome(context.Background(), "a@example.com"); err != nil {
		t.Fatal(err)
	}
	msgs := f.wait(t, 1)
	// Close returns when the workers are done; a retry that was wrongly
	// scheduled after the success either already ran (second message) or is
	// stopped now and logged.
	if err := m.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := len(f.messages()); got != 1 || len(msgs) != 1 || lb.has("dropped at shutdown") {
		t.Fatalf("delivered %d times, log:\n%s", got, lb.String())
	}
	if got := f.rcpts.Load(); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
}

// A dropped connection is a network failure and is retried.
func TestRetryAfterNetworkError(t *testing.T) {
	f := newFake(t, nil, false, false)
	f.setDropConn(func(n int) bool { return n == 1 })
	m := newRetryMailer(t, retrySettings(f, 3, 10*time.Millisecond), nil)
	if err := m.SendTwoFactorEmail(context.Background(), "a@example.com", "123456"); err != nil {
		t.Fatal(err)
	}
	f.wait(t, 1)
	if got := f.conns.Load(); got != 2 {
		t.Fatalf("connections = %d, want 2", got)
	}
}

// Nothing is listening: connection refused is a network error and is
// retried; a retry still waiting at shutdown is dropped and Close does not
// wait for it.
func TestRetryConnectionRefusedAndClose(t *testing.T) {
	f := newFake(t, nil, false, false)
	s := retrySettings(f, 3, 10*time.Minute)
	f.ln.Close()
	m := newRetryMailer(t, s, nil)
	if err := m.SendWelcome(context.Background(), "a@example.com"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a scheduled retry", func() bool {
		m.mu.RLock()
		defer m.mu.RUnlock()
		return len(m.retries) == 1
	})
	start := time.Now()
	if err := m.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("Close waited for the retry")
	}
	if len(m.retries) != 0 {
		t.Fatal("retry timers left after Close")
	}
}

// A 5xx reply is final: one attempt only.
func TestNoRetryAfter5xx(t *testing.T) {
	for _, reply := range []string{"550 5.1.1 no such user", "554 5.7.1 rejected", "535 5.7.8 bad credentials"} {
		t.Run(reply[:3], func(t *testing.T) {
			f := newFake(t, nil, false, false)
			f.setRcptReply(func(int) string { return reply })
			m, lb := newLoggedMailer(t, retrySettings(f, 5, 5*time.Millisecond), nil)
			if err := m.SendWelcome(context.Background(), "a@example.com"); err != nil {
				t.Fatal(err)
			}
			// The final-failure line is written instead of scheduling a retry.
			waitFor(t, "the final failure", func() bool { return lb.has("sending mail failed") })
			if got, pending := f.rcpts.Load(), m.pendingRetries(); got != 1 || pending != 0 {
				t.Fatalf("attempts = %d, pending retries %d, want 1 and 0", got, pending)
			}
			if len(f.messages()) != 0 {
				t.Fatal("mail delivered")
			}
		})
	}
}

// RetryAttempts caps the deliveries of one mail, the first included.
func TestAttemptCap(t *testing.T) {
	f := newFake(t, nil, false, false)
	f.setRcptReply(func(int) string { return "451 busy" })
	m, lb := newLoggedMailer(t, retrySettings(f, 3, 5*time.Millisecond), nil)
	if err := m.SendWelcome(context.Background(), "a@example.com"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the final failure", func() bool { return lb.has("attempts=3") })
	if got, pending := f.rcpts.Load(), m.pendingRetries(); got != 3 || pending != 0 {
		t.Fatalf("attempts = %d, pending retries %d, want 3 and 0", got, pending)
	}
}

// With one attempt (the default of a bare Settings) nothing is retried.
func TestRetriesOffByDefault(t *testing.T) {
	f := newFake(t, nil, false, false)
	f.setRcptReply(func(int) string { return "451 busy" })
	m, lb := newLoggedMailer(t, baseSettings(f, "off"), nil)
	if err := m.SendWelcome(context.Background(), "a@example.com"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the final failure", func() bool { return lb.has("sending mail failed") })
	if got, pending := f.rcpts.Load(), m.pendingRetries(); got != 1 || pending != 0 {
		t.Fatalf("attempts = %d, pending retries %d, want 1 and 0", got, pending)
	}
}

// A mailed code is not delivered after it expired: neither a retry that
// would start too late nor a mail that waited too long.
func TestStaleCodeNotDelivered(t *testing.T) {
	t.Run("retry would be too late", func(t *testing.T) {
		f := newFake(t, nil, false, false)
		f.setRcptReply(func(n int) string {
			if n == 1 {
				return "451 busy"
			}
			return ""
		})
		s := retrySettings(f, 4, 5*time.Second)
		s.CodeExpiry = time.Second
		m, lb := newLoggedMailer(t, s, nil)
		if err := m.SendTwoFactorEmail(context.Background(), "a@example.com", "123456"); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the refusal to retry", func() bool { return lb.has("too old to retry") })
		pending := m.pendingRetries()
		if pending != 0 || len(f.messages()) != 0 {
			t.Fatalf("pending retries %d, messages %d", pending, len(f.messages()))
		}
	})
	t.Run("expired while waiting", func(t *testing.T) {
		f := newFake(t, nil, false, false)
		f.setRcptReply(func(n int) string {
			if n == 1 {
				return "451 busy"
			}
			return ""
		})
		var offset atomic.Int64
		base := time.Now()
		now := func() time.Time { return base.Add(time.Duration(offset.Load())) }
		s := retrySettings(f, 4, 300*time.Millisecond)
		s.CodeExpiry = 10 * time.Minute
		m, lb := newLoggedMailer(t, s, now)
		if err := m.SendProtectedActionToken(context.Background(), "a@example.com", "654321"); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "a scheduled retry", func() bool { return m.pendingRetries() == 1 })
		offset.Store(int64(11 * time.Minute)) // the retry is due after the code expired
		waitFor(t, "the stale retry to be dropped", func() bool { return lb.has("too old to deliver") })
		if got := f.rcpts.Load(); got != 1 || len(f.messages()) != 0 {
			t.Fatalf("attempts %d, messages %d: stale code delivered", got, len(f.messages()))
		}
	})
	t.Run("expired in the queue", func(t *testing.T) {
		f := newFake(t, nil, false, false)
		var offset atomic.Int64
		base := time.Now()
		now := func() time.Time { return base.Add(time.Duration(offset.Load())) }
		s := baseSettings(f, "off")
		s.Workers = 1
		m, lb := newLoggedMailer(t, s, now)
		// A mail that was queued 11 minutes ago, as after a long backlog.
		m.mu.RLock()
		m.pq <- queued{kind: "TwoFactorEmail", to: "a@example.com", raw: []byte("Subject: x\r\n\r\nx\r\n"), at: now().Add(-11 * time.Minute)}
		m.mu.RUnlock()
		waitFor(t, "the stale mail to be dropped", func() bool { return lb.has("too old to deliver") })
		if len(f.messages()) != 0 || f.conns.Load() != 0 {
			t.Fatal("expired code delivered")
		}
		// A fresh one still goes out.
		if err := m.SendTwoFactorEmail(context.Background(), "a@example.com", "111111"); err != nil {
			t.Fatal(err)
		}
		f.wait(t, 1)
	})
}

// A retried mail goes back to its own lane.
func TestRequeueKeepsLanes(t *testing.T) {
	s := Settings{RetryAttempts: 3, RetryBackoff: time.Second, RetryMaxAge: time.Hour, CodeExpiry: time.Hour}
	m := &Mailer{s: s, log: quietLog(), now: time.Now, q: make(chan queued, 1), pq: make(chan queued, 1),
		retries: map[*time.Timer]struct{}{}}
	m.requeue(queued{kind: "TwoFactorEmail", at: time.Now()}, time.Second)
	m.requeue(queued{kind: "Welcome", at: time.Now()}, time.Second)
	if len(m.pq) != 1 || len(m.q) != 1 {
		t.Fatalf("pq=%d q=%d", len(m.pq), len(m.q))
	}
	// Full lane: the retry waits another step instead of being lost or
	// blocking, and is dropped once its age limit passes.
	m.requeue(queued{kind: "Welcome", at: time.Now()}, time.Second)
	if len(m.retries) != 1 {
		t.Fatalf("retries = %d, want 1", len(m.retries))
	}
	for tm := range m.retries {
		tm.Stop()
	}
	m.requeue(queued{kind: "Welcome", at: time.Now().Add(-2 * time.Hour)}, time.Second)
	if len(m.retries) != 1 {
		t.Fatalf("expired retry was scheduled: %d", len(m.retries))
	}
}

func TestTransient(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"421", fmt.Errorf("smtp greeting: %w", &textproto.Error{Code: 421, Msg: "busy"}), true},
		{"451", fmt.Errorf("smtp rcpt: %w", &textproto.Error{Code: 451, Msg: "later"}), true},
		{"550", fmt.Errorf("smtp rcpt: %w", &textproto.Error{Code: 550, Msg: "no"}), false},
		{"554", fmt.Errorf("smtp greeting: %w", &textproto.Error{Code: 554, Msg: "no"}), false},
		{"535", fmt.Errorf("smtp auth: %w", &textproto.Error{Code: 535, Msg: "bad"}), false},
		{"eof", fmt.Errorf("smtp ehlo: %w", io.EOF), true},
		{"unexpected eof", fmt.Errorf("smtp data: %w", io.ErrUnexpectedEOF), true},
		{"op error", fmt.Errorf("smtp dial: %w", &net.OpError{Op: "dial", Err: errors.New("connection refused")}), true},
		{"deadline", fmt.Errorf("smtp dial: %w", context.DeadlineExceeded), true},
		{"cancelled", fmt.Errorf("smtp dial: %w", context.Canceled), false},
		{"certificate", fmt.Errorf("smtp starttls: %w", &tls.CertificateVerificationError{Err: errors.New("bad")}), false},
		{"local refusal", errors.New("smtp: server does not offer STARTTLS"), false},
	}
	for _, tc := range tests {
		if got := transient(tc.err); got != tc.want {
			t.Errorf("%s: transient = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestMaxAgeAndDelay(t *testing.T) {
	s := Settings{RetryAttempts: 4, RetryBackoff: 30 * time.Second, RetryMaxAge: time.Hour,
		CodeExpiry: 10 * time.Minute, TokenLifetime: 24 * time.Hour, InvitationLifetime: 5 * 24 * time.Hour}
	for kind, want := range map[string]time.Duration{
		"TwoFactorEmail": 10 * time.Minute, "ProtectedActionToken": 10 * time.Minute, "SendOTP": 5 * time.Minute,
		"VerifyEmail": time.Hour, "OrgInvite": time.Hour, "NewDeviceLoggedIn": time.Hour, "Welcome": time.Hour,
	} {
		if got := s.maxAge(kind); got != want {
			t.Errorf("maxAge(%s) = %v, want %v", kind, got, want)
		}
	}
	s.RetryMaxAge = 24 * time.Hour
	if got := s.maxAge("OrgInvite"); got != 24*time.Hour {
		t.Errorf("invite capped at the retry age: %v", got)
	}
	for n, want := range []time.Duration{30 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 8 * time.Minute} {
		if got := s.retryDelay(n); got != want {
			t.Errorf("retryDelay(%d) = %v, want %v", n, got, want)
		}
	}
}

func TestFromConfigRetry(t *testing.T) {
	cfg, err := config.Load(config.MapLookup(map[string]string{
		"WARDEND_DOMAIN": "https://vault.example.com", "WARDEND_SMTP_HOST": "smtp.example.com",
		"WARDEND_SMTP_FROM": "noreply@example.com", "WARDEND_SMTP_RETRY_ATTEMPTS": "6",
		"WARDEND_SMTP_RETRY_BACKOFF": "2m", "WARDEND_EMAIL_2FA_EXPIRATION": "3m",
	}))
	if err != nil {
		t.Fatal(err)
	}
	s, err := FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s.RetryAttempts != 6 || s.RetryBackoff != 2*time.Minute || s.RetryMaxAge != time.Hour || s.CodeExpiry != 3*time.Minute {
		t.Errorf("settings = %+v", s)
	}
	if got := s.maxAge("TwoFactorEmail"); got != 3*time.Minute {
		t.Errorf("2FA mail max age = %v", got)
	}
	for _, bad := range []string{"0", "11", "x"} {
		cfg2, err := config.Load(config.MapLookup(map[string]string{
			"WARDEND_DOMAIN": "https://vault.example.com", "WARDEND_SMTP_HOST": "smtp.example.com",
			"WARDEND_SMTP_FROM": "noreply@example.com", "WARDEND_SMTP_RETRY_ATTEMPTS": bad,
		}))
		if err != nil {
			continue
		}
		if _, err := FromConfig(cfg2); err == nil {
			t.Errorf("attempts %q accepted", bad)
		}
	}
}
