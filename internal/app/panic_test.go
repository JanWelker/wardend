package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// syncBuf is a log sink shared with background goroutines.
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

func TestProtectLogsStackAndMasks(t *testing.T) {
	var buf syncBuf
	log := slog.New(slog.NewTextHandler(&buf, nil))
	if Protect(log, "ok", func() {}) {
		t.Fatal("no panic reported as panic")
	}
	if !Protect(log, "icon fetch", func() { panic(errors.New("bad\nline for alice@example.com")) }) {
		t.Fatal("panic not reported")
	}
	out := buf.String()
	for _, want := range []string{"level=ERROR", "in=\"icon fetch\"", "stack=", "TestProtectLogsStackAndMasks", "<email>"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "alice@example.com") || strings.Contains(out, "bad\nline") {
		t.Errorf("panic value logged unmasked:\n%s", out)
	}
}

func TestGoRecovers(_ *testing.T) {
	done := make(chan struct{})
	Go(slog.New(slog.DiscardHandler), "test", func() {
		defer close(done)
		panic("background bug")
	})
	<-done // the test binary would have died without the recover
}

// A panicking service is restarted after a growing backoff until ctx ends,
// instead of staying dead while the process looks healthy.
func TestServiceRestartedAfterPanic(t *testing.T) {
	var buf syncBuf
	log := slog.New(slog.NewTextHandler(&buf, nil))
	ticks := make(chan time.Duration)
	fire := make(chan time.Time)
	j := &Jobs{after: func(d time.Duration) <-chan time.Time { ticks <- d; return fire }}
	var starts atomic.Int32
	running := make(chan struct{})
	j.Service("hub", func(ctx context.Context) {
		if starts.Add(1) <= 2 {
			panic("boom")
		}
		close(running)
		<-ctx.Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { j.Run(ctx, log); close(stopped) }()

	for _, want := range []time.Duration{time.Second, 2 * time.Second} {
		if got := <-ticks; got != want {
			t.Fatalf("backoff %v, want %v", got, want)
		}
		fire <- time.Time{}
	}
	<-running
	cancel()
	<-stopped
	if n := starts.Load(); n != 3 {
		t.Fatalf("service started %d times, want 3", n)
	}
	if out := buf.String(); !strings.Contains(out, "stack=") || strings.Count(out, "service panicked, restarting") != 2 {
		t.Errorf("unexpected log:\n%s", out)
	}
}

// A service that panics while shutting down is not started again.
func TestServiceNotRestartedAfterCancel(t *testing.T) {
	j := &Jobs{after: func(time.Duration) <-chan time.Time { t.Error("restart scheduled after cancel"); return nil }}
	var starts atomic.Int32
	j.Service("hub", func(ctx context.Context) {
		starts.Add(1)
		<-ctx.Done()
		panic("closing")
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	j.Run(ctx, slog.New(slog.DiscardHandler))
	if starts.Load() != 1 {
		t.Fatalf("started %d times", starts.Load())
	}
}

// The send callback of MailUniformly runs in its own goroutine.
func TestMailUniformlySendPanic(t *testing.T) {
	var buf syncBuf
	d := &Deps{Log: slog.New(slog.NewTextHandler(&buf, nil))}
	d.MailUniformly(context.Background(), MailKindPasswordHint, "a@example.com", func(context.Context) error { panic("template bug") })
	if out := buf.String(); !strings.Contains(out, `in="mail password-hint"`) || !strings.Contains(out, "stack=") {
		t.Fatalf("send panic not logged:\n%s", out)
	}
}

func TestJobPanicLogsStack(t *testing.T) {
	var buf syncBuf
	runJob(context.Background(), slog.New(slog.NewTextHandler(&buf, nil)), job{name: "purge", fn: func(context.Context) error { panic("x") }})
	if out := buf.String(); !strings.Contains(out, "stack=") || !strings.Contains(out, "job purge") {
		t.Errorf("job panic without stack:\n%s", out)
	}
}

// A failed send is logged without the recipient the SMTP server echoed.
func TestMailUniformlySendErrorLogHoldsNoAddress(t *testing.T) {
	var buf syncBuf
	d := &Deps{Log: slog.New(slog.NewTextHandler(&buf, nil))}
	d.MailUniformly(context.Background(), MailKindPasswordHint, "marker@example.com", func(context.Context) error {
		return errors.New("550 <marker@example.com> unknown mailbox")
	})
	out := buf.String()
	if !strings.Contains(out, "unknown mailbox") || strings.Contains(out, "marker@example.com") {
		t.Fatalf("unexpected log:\n%s", out)
	}
}
