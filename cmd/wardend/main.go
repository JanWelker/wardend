// Command wardend runs the server. Configuration comes from WARDEND_*
// environment variables (see internal/config).
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // the scratch image has no zoneinfo

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/server"
)

// Set at link time: -ldflags "-X main.version=1.2.3 -X main.commit=abc -X main.date=2026-01-01T00:00:00Z".
var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func versionString() string {
	return fmt.Sprintf("wardend %s (commit %s, built %s)", version, commit, date)
}

func main() {
	if len(os.Args) > 1 {
		os.Exit(subcommand(os.Args[1:]))
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "wardend:", err)
		os.Exit(1)
	}
}

// subcommand handles "wardend hash" (prints an Argon2id PHC string for
// WARDEND_ADMIN_TOKEN from a password read on stdin), "wardend version" /
// "--version", and "wardend healthcheck" (for container HEALTHCHECK in an
// image without a shell or curl).
func subcommand(args []string) int {
	switch args[0] {
	case "version", "--version", "-version", "-v":
		fmt.Println(versionString())
		return 0
	case "healthcheck":
		return healthcheck(os.LookupEnv, healthClient(), os.Stderr)
	case "help", "--help", "-h":
		fmt.Fprintln(os.Stderr, "usage: wardend [hash|version|healthcheck]")
		return 0
	case "hash":
		var pw string
		if _, err := fmt.Fscanln(os.Stdin, &pw); err != nil || len(pw) < 12 {
			fmt.Fprintln(os.Stderr, "usage: echo '<admin password, 12+ chars>' | wardend hash")
			return 2
		}
		fmt.Println(crypto.HashArgon2idPHC(pw))
		return 0
	default:
		fmt.Fprintln(os.Stderr, "usage: wardend [hash|version|healthcheck]")
		return 2
	}
}

func run() error {
	cfg, err := config.Load(nil)
	if err != nil {
		return err
	}
	cfg.Version, cfg.Commit = version, commit
	level := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}[cfg.LogLevel]
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv, err := server.New(ctx, cfg, server.Options{Log: log})
	if err != nil {
		return err
	}
	srv.LogStartup(ctx)
	started := time.Now()
	defer func() { log.Info("stopped", "uptime", time.Since(started).Round(time.Second).String()) }()
	srv.StartJobs()
	hs := srv.HTTPServer()
	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "version", version, "addr", cfg.ListenAddr, "domain", cfg.Domain)
		errc <- hs.ListenAndServe()
	}()

	var runErr error
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			runErr = err
		}
	case <-ctx.Done():
		log.Info("shutting down")
	}
	// From here a second SIGINT or SIGTERM ends the process at once, so a
	// stuck shutdown can be forced from a terminal or by the orchestrator.
	force := make(chan os.Signal, 1)
	signal.Notify(force, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(force)
	stop()
	go forceExit(force, log, os.Exit)

	// Graceful order, each step with its own budget: stop accepting and
	// finish in-flight requests, then stop jobs and the websocket hub,
	// drain the mail queue, close the db.
	if err := server.DrainHTTP(hs, cfg.HTTPShutdownTimeout); err != nil {
		runErr = errors.Join(runErr, fmt.Errorf("shutdown: %w", err))
	}
	if err := srv.Shutdown(server.DefaultShutdownTimeouts); err != nil {
		runErr = errors.Join(runErr, fmt.Errorf("shutdown: %w", err))
	}
	return runErr
}

// forceExit ends the process with status 1 on the first signal from sig.
func forceExit(sig <-chan os.Signal, log *slog.Logger, exit func(int)) {
	s, ok := <-sig
	if !ok {
		return
	}
	log.Error("second signal during shutdown, exiting now", "signal", s.String())
	exit(1)
}

// healthURL builds the liveness URL from the same settings the server uses:
// the port (and a loopback or specific host) of WARDEND_LISTEN_ADDR, and the
// path prefix of WARDEND_DOMAIN, because the server only answers below it.
func healthURL(getenv func(string) (string, bool)) string {
	addr, ok := getenv("WARDEND_LISTEN_ADDR")
	if !ok || strings.TrimSpace(addr) == "" {
		addr = "127.0.0.1:8000" // keep in sync with internal/config
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host, port = "127.0.0.1", "8000"
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	prefix := ""
	if dom, ok := getenv("WARDEND_DOMAIN"); ok {
		if u, err := url.Parse(dom); err == nil {
			prefix = strings.TrimRight(u.EscapedPath(), "/")
		}
	}
	return "http://" + net.JoinHostPort(host, port) + prefix + "/alive"
}

// healthClient is the client of the healthcheck: it talks to the local server
// only, so it ignores HTTP(S)_PROXY and never follows redirects.
func healthClient() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		Timeout:       3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// healthcheck returns 0 when the server answers /alive with 200 within 3s.
func healthcheck(getenv func(string) (string, bool), c *http.Client, errw io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL(getenv), http.NoBody)
	if err != nil {
		fmt.Fprintln(errw, "healthcheck:", err)
		return 1
	}
	resp, err := c.Do(req)
	if err != nil {
		fmt.Fprintln(errw, "healthcheck:", err)
		return 1
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(errw, "healthcheck: status", resp.StatusCode)
		return 1
	}
	return 0
}
