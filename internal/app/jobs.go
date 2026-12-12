package app

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Jobs runs periodic background tasks (purging deleted sends, emergency
// access timers, event retention, ...). Modules add jobs in Register; the
// server starts them with Run and stops them on shutdown.
type Jobs struct {
	mu   sync.Mutex
	jobs []job
	svcs []service

	// after replaces time.After for the restart backoff, for tests.
	after func(time.Duration) <-chan time.Time
}

// Restart backoff of a panicking service: doubles from serviceRestartFirst up
// to serviceRestartCap, so a service that panics on every start costs one
// log line a minute, not a busy loop.
const (
	serviceRestartFirst = time.Second
	serviceRestartCap   = time.Minute
)

type service struct {
	name string
	fn   func(ctx context.Context)
}

// Service registers a long-running task (e.g. the websocket hub) that Run
// starts once and that must return when ctx is done. Run waits for it. A
// service that panics is logged with its stack and started again after a
// backoff: it would otherwise stay dead (live sync, push delivery) until
// the process restarts, while every health check still passes.
func (j *Jobs) Service(name string, fn func(ctx context.Context)) {
	j.mu.Lock()
	j.svcs = append(j.svcs, service{name: name, fn: fn})
	j.mu.Unlock()
}

type job struct {
	name  string
	every time.Duration
	fn    func(ctx context.Context) error
}

// Every schedules fn every interval (first run after one interval). A
// failing run is logged; a panicking run is recovered and logged.
func (j *Jobs) Every(name string, interval time.Duration, fn func(ctx context.Context) error) {
	if interval < time.Second {
		panic("app: job interval too short: " + name)
	}
	j.mu.Lock()
	j.jobs = append(j.jobs, job{name: name, every: interval, fn: fn})
	j.mu.Unlock()
}

// Names returns the scheduled job names.
func (j *Jobs) Names() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []string
	for _, x := range j.jobs {
		out = append(out, x.name)
	}
	return out
}

// Run starts every job and blocks until ctx is done.
func (j *Jobs) Run(ctx context.Context, log *slog.Logger) {
	j.mu.Lock()
	jobs := append([]job(nil), j.jobs...)
	svcs := append([]service(nil), j.svcs...)
	j.mu.Unlock()
	var wg sync.WaitGroup
	for _, x := range svcs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j.runService(ctx, log, x)
		}()
	}
	for _, x := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(x.every)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					runJob(ctx, log, x)
				}
			}
		}()
	}
	wg.Wait()
}

// runService runs x until ctx is done, restarting it after a panic. A
// service that returns without panicking is not restarted.
func (j *Jobs) runService(ctx context.Context, log *slog.Logger, x service) {
	after := j.after
	if after == nil {
		after = time.After
	}
	delay := serviceRestartFirst
	for {
		if !Protect(log, "service "+x.name, func() { x.fn(ctx) }) || ctx.Err() != nil {
			return
		}
		log.Error("service panicked, restarting", "service", x.name, "after", delay.String())
		select {
		case <-ctx.Done():
			return
		case <-after(delay):
		}
		delay = min(2*delay, serviceRestartCap)
	}
}

func runJob(ctx context.Context, log *slog.Logger, x job) {
	Protect(log, "job "+x.name, func() {
		if err := x.fn(ctx); err != nil {
			log.Error("job failed", "job", x.name, "err", err)
		}
	})
}
