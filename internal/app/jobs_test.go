package app

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// A failing job is logged with its name and does not stop the others; a
// successful one stays silent.
func TestRunJobLogsFailure(t *testing.T) {
	var buf syncBuf
	log := slog.New(slog.NewTextHandler(&buf, nil))
	runJob(context.Background(), log, job{name: "ok", fn: func(context.Context) error { return nil }})
	if buf.String() != "" {
		t.Fatalf("a successful job logged: %q", buf.String())
	}
	runJob(context.Background(), log, job{name: "purge", fn: func(context.Context) error { return errors.New("db down") }})
	if out := buf.String(); !strings.Contains(out, "job failed") || !strings.Contains(out, "purge") {
		t.Fatalf("failure not logged: %q", out)
	}
}

// A busy loop of a job is refused at registration, not at run time.
func TestEveryRejectsShortInterval(t *testing.T) {
	j := &Jobs{}
	defer func() {
		if recover() == nil {
			t.Fatal("interval below one second accepted")
		}
	}()
	j.Every("tight", 10*time.Millisecond, func(context.Context) error { return nil })
}

func TestEveryRegistersNames(t *testing.T) {
	j := &Jobs{}
	j.Every("a", time.Second, func(context.Context) error { return nil })
	j.Every("b", time.Minute, func(context.Context) error { return nil })
	if got := strings.Join(j.Names(), ","); got != "a,b" {
		t.Fatalf("names = %q", got)
	}
}

// Run returns only once the context is cancelled and every service has
// returned: shutdown waits for it before the database closes.
func TestRunWaitsForServicesAfterCancel(t *testing.T) {
	var buf syncBuf
	log := slog.New(slog.NewTextHandler(&buf, nil))
	j := &Jobs{}
	release := make(chan struct{})
	started := make(chan struct{})
	j.Service("slow", func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		<-release
	})
	j.Every("never", time.Hour, func(context.Context) error { t.Error("job ran before its interval"); return nil })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { j.Run(ctx, log); close(done) }()
	<-started
	cancel()
	select {
	case <-done:
		t.Fatal("Run returned while a service was still running")
	default:
	}
	close(release)
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not return after the service finished")
	}
}
