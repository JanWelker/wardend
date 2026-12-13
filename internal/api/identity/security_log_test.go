package identity_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func logLines(out, msg string) []string {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, `msg="`+msg+`"`) || strings.Contains(l, "msg="+msg+" ") {
			lines = append(lines, l)
		}
	}
	return lines
}

// Security log lines name the account's id where one is known, never its
// address: a failed login of an existing account carries it, one of an
// unknown address does not.
func TestLoginFailedLogCarriesUserID(t *testing.T) {
	var buf syncBuf
	srv := testutil.NewServerWith(t, testutil.Options{Log: slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))})
	alice := srv.NewUser("alice@example.com")

	wrong := srv.NewClient("alice@example.com")
	wrong.Password = "not the password"
	form := alice.LoginForm()
	form.Set("password", wrong.PasswordHash())
	if st, _ := alice.Token(form); st != http.StatusBadRequest {
		t.Fatalf("wrong password: %d", st)
	}
	ghost := srv.NewClient("ghost@example.com")
	if st, _ := ghost.Login(); st != http.StatusBadRequest {
		t.Fatalf("unknown address: %d", st)
	}

	lines := logLines(buf.String(), "login failed")
	if len(lines) != 2 {
		t.Fatalf("login failed lines: %v", lines)
	}
	if !strings.Contains(lines[0], "user="+alice.UserID) || alice.UserID == "" {
		t.Errorf("failed login of an account lacks its id: %s", lines[0])
	}
	if strings.Contains(lines[1], "user=") {
		t.Errorf("failed login of an unknown address names a user: %s", lines[1])
	}
	if strings.Contains(buf.String(), "example.com") {
		t.Errorf("log names an address:\n%s", buf.String())
	}
}

// A failed token check is logged at info with a reason and, for a token the
// server issued, the account's id; a flood of them is cut to a few lines.
func TestTokenCheckFailureLogged(t *testing.T) {
	var buf syncBuf
	srv := testutil.NewServerWith(t, testutil.Options{Log: slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))})
	alice := srv.NewUser("alice@example.com")
	if st := alice.GetJSON("/api/accounts/profile", nil); st != http.StatusOK {
		t.Fatalf("profile: %d", st)
	}
	if _, err := srv.Deps.Store.DB().ExecContext(t.Context(), `UPDATE users SET security_stamp='other' WHERE uuid=?`, alice.UserID); err != nil {
		t.Fatal(err)
	}
	if st := alice.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Fatalf("stale token: %d", st)
	}
	lines := logLines(buf.String(), "token check failed")
	if len(lines) != 1 || !strings.Contains(lines[0], "user="+alice.UserID) || !strings.Contains(lines[0], "reason=stamp") ||
		!strings.Contains(lines[0], "level=INFO") {
		t.Fatalf("lines: %v", lines)
	}
	if strings.Contains(buf.String(), alice.AccessToken) {
		t.Fatal("log holds the token")
	}

	alice.AccessToken = "garbage"
	for range 50 {
		alice.GetJSON("/api/accounts/profile", nil)
	}
	if n := len(logLines(buf.String(), "token check failed")); n < 2 || n > 10 {
		t.Fatalf("%d token check lines for a flood, want between 2 and 10", n)
	}
}

// A refusal by the login rate limit has a warn line of its own.
func TestRateLimitRefusalLogged(t *testing.T) {
	var buf syncBuf
	srv := testutil.NewServerWith(t, testutil.Options{Log: slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))},
		func(c *config.Config) { c.LoginRateLimit = config.RateLimit{PerMinute: 1, Burst: 2} })
	c := srv.NewClient("nobody@example.com")
	for range 6 {
		c.Login()
	}
	lines := logLines(buf.String(), "rate limit refused a request")
	if len(lines) == 0 || !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "route=") {
		t.Fatalf("lines: %v", lines)
	}
}
