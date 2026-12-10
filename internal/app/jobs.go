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
}

type service struct {
	name string
	fn   func(ctx context.Context)
}

// Service registers a long-running task (e.g. the websocket hub) that Run
// starts once and that must return when ctx is done. Run waits for it.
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
			defer func() {
				if v := recover(); v != nil {
					log.Error("service panicked", "service", x.name, "panic", v)
				}
			}()
			x.fn(ctx)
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

func runJob(ctx context.Context, log *slog.Logger, x job) {
	defer func() {
		if v := recover(); v != nil {
			log.Error("job panicked", "job", x.name, "panic", v)
		}
	}()
	if err := x.fn(ctx); err != nil {
		log.Error("job failed", "job", x.name, "err", err)
	}
}
