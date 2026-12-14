// Package server wires everything together: it opens the database, loads
// the signing key, builds app.Deps, registers every module and wraps the
// router in the global middleware.
package server

import (
	"context"
	"crypto/rsa"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/api/admin"
	"github.com/JanWelker/wardend/internal/api/emergency"
	"github.com/JanWelker/wardend/internal/api/icons"
	"github.com/JanWelker/wardend/internal/api/identity"
	"github.com/JanWelker/wardend/internal/api/orgs"
	"github.com/JanWelker/wardend/internal/api/sends"
	"github.com/JanWelker/wardend/internal/api/sso"
	"github.com/JanWelker/wardend/internal/api/twofactor"
	"github.com/JanWelker/wardend/internal/api/vault"
	"github.com/JanWelker/wardend/internal/api/web"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/clock"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/db"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/mail"
	"github.com/JanWelker/wardend/internal/notify"
	"github.com/JanWelker/wardend/internal/push"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/store"
)

// DBFile is the database file name in the data directory.
const DBFile = "db.sqlite3"

// Options override parts of the wiring, for tests.
type Options struct {
	Log   *slog.Logger
	Clock clock.Clock
	// Mailer, when set, is kept even if SMTP is configured (app.Deps.KeepMailer).
	Mailer   app.Mailer
	Notifier app.Notifier
	// SkipModules leaves the named modules unregistered. Tests of a hook
	// contract use it to install their own provider without colliding with
	// the real module ("installed twice" still panics).
	SkipModules []string
}

// Server is a wired application.
type Server struct {
	Deps    *app.Deps
	Handler http.Handler
	// Router holds every registered route (Router.Routes) for tests.
	Router   *httpx.Router
	db       *sql.DB
	files    *storage.Files
	instance *instanceGuard

	jobsCancel context.CancelFunc
	jobsDone   chan struct{}
}

// ModuleNames returns the module names in registration order.
func ModuleNames() []string {
	out := make([]string, len(modules))
	for i, m := range modules {
		out[i] = m.name
	}
	return out
}

// module is the signature every module exposes.
type module struct {
	name     string
	register func(*httpx.Router, *app.Deps) error
}

// modules in registration order. notify and mail come first because they may
// replace d.Notifier / d.Mailer. web comes last because it serves the web
// vault from "GET /", the least specific pattern.
var modules = []module{
	{"notify", notify.Register},
	{"push", push.Register},
	{"mail", mail.Register},
	{"identity", identity.Register},
	{"sso", sso.Register},
	{"accounts", accounts.Register},
	{"vault", vault.Register},
	{"sends", sends.Register},
	{"orgs", orgs.Register},
	{"twofactor", twofactor.Register},
	{"emergency", emergency.Register},
	{"admin", admin.Register},
	{"icons", icons.Register},
	{"web", web.Register},
}

// New builds the server from cfg.
func New(ctx context.Context, cfg *config.Config, opt Options) (*Server, error) {
	log := opt.Log
	if log == nil {
		log = slog.Default()
	}
	clk := opt.Clock
	if clk == nil {
		clk = clock.System{}
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	sqlDB, err := openDB(ctx, cfg, log)
	if err != nil {
		return nil, err
	}
	s := &Server{db: sqlDB}
	fail := func(err error) (*Server, error) { //nolint:contextcheck // Close releases resources without a request context
		s.Close()
		return nil, err
	}
	st := store.New(sqlDB)
	keyOpts := auth.KeyOptions{Log: log, BeforeCreate: func(file string) error {
		// Recorded before the file exists: if the process stops between
		// creating the key and endSessionsOfReplacedKeys, the next start
		// still sees a key that differs from the recorded one.
		return st.SetServerKeyID(ctx, serverKeyName[file], "", clk.Now())
	}}
	keys, err := loadKeys(cfg, keyOpts, log)
	if err != nil {
		return fail(err)
	}
	key, codeKey := keys.signing, keys.code
	if err := endSessionsOfReplacedKeys(ctx, st, keys, clk.Now(), log); err != nil {
		return fail(err)
	}
	s.files, err = storage.Open(cfg.DataDir)
	if err != nil {
		return fail(err)
	}
	if s.instance, err = newInstanceGuard(log, cfg.DataDir, cfg.DatabaseURL); err != nil {
		return fail(err)
	}
	ictx, icancel := context.WithTimeout(ctx, 10*time.Second)
	s.instance.check(ictx)
	icancel()
	mailer := opt.Mailer
	if mailer == nil {
		mailer = &app.RecordingMailer{Discard: true}
	}
	notifier := opt.Notifier
	if notifier == nil {
		notifier = &app.RecordingNotifier{}
	}
	d := &app.Deps{
		Config:     cfg,
		Store:      st,
		Auth:       auth.New(key, cfg.DomainOrigin, clk),
		CodeKey:    codeKey,
		Log:        log,
		Clock:      clk,
		Mailer:     mailer,
		KeepMailer: opt.Mailer != nil,
		Notifier:   notifier,
		Files:      s.files,
		Limits:     app.NewLimiters(cfg, clk),
		Hooks:      app.NewHooks(),
		Jobs:       &app.Jobs{},
	}
	d.OtherInstance = s.instance.status
	s.Deps = d

	r := httpx.NewRouter(log)
	s.Router = r
	skip := map[string]bool{}
	for _, n := range opt.SkipModules {
		skip[n] = true
	}
	for _, m := range modules {
		if skip[m.name] {
			continue
		}
		if err := m.register(r, d); err != nil {
			return fail(fmt.Errorf("module %s: %w", m.name, err))
		}
	}

	d.Jobs.Every("instance-check", time.Minute, func(ctx context.Context) error {
		s.instance.check(ctx)
		return nil
	})

	// Staging files of uploads that never finished (a crash between
	// receiving a file and committing or discarding it).
	d.Jobs.Every("storage-sweep-staging", time.Hour, func(ctx context.Context) error {
		n, err := d.Files.SweepStaging(ctx, storage.StagingGrace)
		if n > 0 {
			log.Info("removed left-over staging files", "count", n)
		}
		return err
	})

	// Every module has read its settings now; a WARDEND_* variable nothing
	// read is most likely misspelled (config.UnreadVars says why this warns
	// rather than refuses). Only the name is logged, never the value.
	for _, name := range cfg.UnreadVars() {
		log.Warn("WARDEND_ variable has no effect: misspelled, or its feature is not configured", "var", name)
	}

	// In redirect mode the web vault loads icons from the external service.
	iconCSP, err := icons.CSPSources(cfg)
	if err != nil {
		return fail(err)
	}
	ipResolver := httpx.NewIPResolver(cfg.TrustedProxies, cfg.ClientIPHeader)
	ipResolver.Log = log
	var h http.Handler = r
	if cfg.DomainPath != "" {
		h = http.StripPrefix(cfg.DomainPath, h)
	}
	s.Handler = httpx.Chain(h,
		ipResolver.RequestID(), // first, so even the panic log line carries it
		httpx.Recover(log),
		ipResolver.Middleware(),
		httpx.BodyReadTimeout(cfg.HTTPBodyReadTimeout),
		httpx.WriteProgressTimeout(cfg.HTTPWriteProgressTimeout),
		httpx.Logging(log),
		httpx.SecurityHeaders(httpx.HeaderOptions{
			HTTPS:                  cfg.IsHTTPS(),
			AllowedIframeAncestors: cfg.AllowedIframeAncestors,
			AllowedConnectSrc:      cfg.AllowedConnectSrc,
			IconServiceCSP:         iconCSP,
		}),
		httpx.CORS(httpx.CORSOptions{DomainOrigin: cfg.DomainOrigin}),
	)
	return s, nil
}

// serverKeyName maps a key file to its row in server_keys.
var serverKeyName = map[string]string{auth.KeyFile: store.ServerKeySigning, auth.CodeKeyFile: store.ServerKeyCode}

// serverKeys are the signing key and the code key with where each came
// from: "data directory", or the file named by its *_FILE setting.
type serverKeys struct {
	signing    *rsa.PrivateKey
	code       crypto.CodeKey
	signingSrc string
	codeSrc    string
}

const dataDirSource = "data directory"

// loadKeys loads both keys. A key whose setting (WARDEND_RSA_KEY_FILE,
// WARDEND_CODE_KEY_FILE) is set is read from that file only: never
// generated, written or chmodded there, and a missing, malformed, too weak
// or too open file refuses the start. A key whose setting is empty lives in
// the data directory as before, created at the first start. The two
// settings are independent.
//
// The key replacement check (endSessionsOfReplacedKeys) compares the keys
// themselves, not where they were read from, so moving a key out of the
// data directory into a secret keeps every session.
func loadKeys(cfg *config.Config, keyOpts auth.KeyOptions, log *slog.Logger) (serverKeys, error) {
	var k serverKeys
	var err error
	if cfg.RSAKeyFile != "" {
		if k.signing, err = auth.LoadKeyFrom(cfg.RSAKeyFile); err != nil {
			return k, fmt.Errorf("WARDEND_RSA_KEY_FILE: %w", err)
		}
		k.signingSrc = cfg.RSAKeyFile
		id, err := auth.SigningKeyID(k.signing)
		if err != nil {
			return k, err
		}
		warnStaleKeyFile(log, auth.CheckStaleKeyFile(cfg.DataDir, auth.KeyFile, cfg.RSAKeyFile, id),
			"WARDEND_RSA_KEY_FILE", filepath.Join(cfg.DataDir, auth.KeyFile))
	} else {
		if k.signing, err = auth.LoadOrCreateKeyWith(cfg.DataDir, keyOpts); err != nil {
			return k, err
		}
		k.signingSrc = dataDirSource
	}
	if cfg.CodeKeyFile != "" {
		if k.code, err = auth.LoadCodeKeyFrom(cfg.CodeKeyFile); err != nil {
			return k, fmt.Errorf("WARDEND_CODE_KEY_FILE: %w", err)
		}
		k.codeSrc = cfg.CodeKeyFile
		warnStaleKeyFile(log, auth.CheckStaleKeyFile(cfg.DataDir, auth.CodeKeyFile, cfg.CodeKeyFile, auth.CodeKeyID(k.code)),
			"WARDEND_CODE_KEY_FILE", filepath.Join(cfg.DataDir, auth.CodeKeyFile))
	} else {
		if k.code, err = auth.LoadOrCreateCodeKeyWith(cfg.DataDir, keyOpts); err != nil {
			return k, err
		}
		k.codeSrc = dataDirSource
	}
	return k, nil
}

// warnStaleKeyFile warns about a key file left in the data directory while
// the setting names another file. It is never used then, and never
// preferred; it is not deleted either, because deleting a key is the
// operator's decision. It should go: the volume, its snapshots and backups
// would otherwise still carry a key.
func warnStaleKeyFile(log *slog.Logger, s auth.StaleKeyFile, setting, path string) {
	switch s {
	case auth.StaleSameKey:
		log.Warn("a copy of the key named by "+setting+" is still in the data directory; it is not used: "+
			"delete it, so the data volume and its backups no longer hold the key", "file", path)
	case auth.StaleDifferentKey:
		log.Warn("the data directory holds a key file that differs from the one named by "+setting+
			"; it is stale and not used: delete it", "file", path)
	}
}

// endSessionsOfReplacedKeys ends every session when the signing key or the
// code key differs from the one the database recorded, and records the keys
// in use. A new key means the old one was lost or removed on purpose, as
// the response to a key that may have been read by someone else: sessions
// from the time of the old key must not outlive it, and refresh tokens and
// approved login-with-device requests do not depend on the key by
// themselves. They end here, in the same transaction that records the new key, so either both happen or
// neither does and the next start tries again. A database without recorded
// keys (from before this check, or new) adopts the keys it finds.
//
// The comparison is by key identifier only, whatever file the key was
// read from: the same key moved from the data directory into a secret is
// unchanged, and an info line says so, which is what an operator checks
// after such a move.
func endSessionsOfReplacedKeys(ctx context.Context, st *store.Store, keys serverKeys, now time.Time, log *slog.Logger) error {
	sigID, err := auth.SigningKeyID(keys.signing)
	if err != nil {
		return err
	}
	current := map[string]string{store.ServerKeySigning: sigID, store.ServerKeyCode: auth.CodeKeyID(keys.code)}
	var replaced, adopted, users []string
	err = st.Tx(ctx, func(tx *store.Store) error {
		recorded, err := tx.ServerKeyIDs(ctx)
		if err != nil {
			return err
		}
		replaced, adopted = replaced[:0], adopted[:0]
		for _, file := range []string{auth.KeyFile, auth.CodeKeyFile} {
			name := serverKeyName[file]
			old, known := recorded[name]
			if known && crypto.ConstantTimeEqual(old, current[name]) {
				continue
			}
			if known {
				replaced = append(replaced, file)
			} else {
				adopted = append(adopted, file)
			}
			if err := tx.SetServerKeyID(ctx, name, current[name], now); err != nil {
				return err
			}
		}
		if len(replaced) == 0 {
			return nil
		}
		users, err = tx.RevokeAllSessions(ctx, now)
		return err
	})
	if err != nil {
		return fmt.Errorf("record the server keys: %w", err)
	}
	src := []any{"signing_key", keys.signingSrc, "code_key", keys.codeSrc}
	switch {
	case len(users) > 0:
		log.Warn("new server key: every user was signed out (new security stamps; refresh tokens, "+
			"login-with-device requests and remembered two-step login devices revoked); users log in again with their master password",
			append([]any{"keys", strings.Join(replaced, ","), "users", len(users)}, src...)...)
	case len(replaced)+len(adopted) > 0:
		// A first start, or a new key with no users to sign out.
		log.Info("server keys recorded", append([]any{"keys", strings.Join(append(replaced, adopted...), ",")}, src...)...)
	default:
		log.Info("server keys unchanged since the last start", src...)
	}
	return nil
}

// openDB opens PostgreSQL when WARDEND_DATABASE_URL is set and SQLite in the
// data directory otherwise. The data directory is needed either way: it
// holds the signing keys, attachments, Sends and icons.
func openDB(ctx context.Context, cfg *config.Config, log *slog.Logger) (*sql.DB, error) {
	if cfg.DatabaseURL == "" {
		return db.Open(ctx, filepath.Join(cfg.DataDir, DBFile))
	}
	d, err := db.OpenPostgres(ctx, cfg.DatabaseURL, db.PostgresOptions{
		MaxOpenConns:    cfg.DatabaseMaxOpenConns,
		MaxIdleConns:    cfg.DatabaseMaxIdleConns,
		ConnMaxLifetime: cfg.DatabaseConnMaxLifetime,
		StartupTimeout:  cfg.DatabaseStartupTimeout,
		Log:             log,
	})
	if err != nil {
		return nil, err
	}
	if err := checkAbandonedSQLite(ctx, cfg, d, log); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// checkAbandonedSQLite refuses to start on an empty PostgreSQL database
// while the data directory still holds a SQLite database with accounts: an
// install switched to PostgreSQL would otherwise come up as an empty vault,
// and users who sign up again would start a second, diverging data set.
// Nothing moves data between the databases.
func checkAbandonedSQLite(ctx context.Context, cfg *config.Config, d *sql.DB, log *slog.Logger) error {
	path := filepath.Join(cfg.DataDir, DBFile)
	n, err := db.SQLiteAccounts(ctx, path)
	if err != nil {
		if cfg.DatabaseIgnoreSQLite {
			return nil
		}
		return fmt.Errorf("WARDEND_DATABASE_URL is set, and %s cannot be read to check that it holds no accounts (%w); "+
			"set WARDEND_DATABASE_IGNORE_SQLITE=true to start with PostgreSQL anyway", DBFile, err)
	}
	if n == 0 {
		return nil
	}
	var pg int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&pg); err != nil {
		return fmt.Errorf("count PostgreSQL accounts: %w", err)
	}
	switch {
	case pg > 0:
		log.Warn("the data directory holds a SQLite database that is not used: wardend runs on PostgreSQL",
			"file", DBFile, "sqlite_accounts", n)
	case cfg.DatabaseIgnoreSQLite:
		log.Warn("starting with an empty PostgreSQL database; the SQLite database in the data directory is not used (WARDEND_DATABASE_IGNORE_SQLITE)",
			"file", DBFile, "sqlite_accounts", n)
	default:
		return fmt.Errorf("WARDEND_DATABASE_URL selects PostgreSQL, which has no accounts, but %s in the data directory has %d: "+
			"wardend does not move data between databases, and would start as an empty vault. "+
			"Unset WARDEND_DATABASE_URL to keep using SQLite, or set WARDEND_DATABASE_IGNORE_SQLITE=true to start with the empty PostgreSQL database",
			DBFile, n)
	}
	return nil
}

// LogStartup logs, once and at info, what an operator needs to know about
// this instance when reading the log later: build, database (SQLite path,
// or PostgreSQL host and database name, never the URL: it may carry the
// password), schema version, data directory, listen address, domain and
// which optional modules are on; then a warning for each risky setting.
func (s *Server) LogStartup(ctx context.Context) {
	cfg, log := s.Deps.Config, s.Deps.Log
	attrs := []any{"version", cfg.Version, "commit", cfg.Commit}
	if cfg.DatabaseURL == "" {
		attrs = append(attrs, "database", db.SQLite.String(), "sqlite_path", filepath.Join(cfg.DataDir, DBFile))
	} else {
		attrs = append(attrs, "database", db.Postgres.String())
		if pc, err := db.ParsePostgresURL(cfg.DatabaseURL); err == nil {
			attrs = append(attrs, "postgres_host", pc.Host, "postgres_database", pc.Database)
		}
	}
	var schema int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&schema); err == nil {
		attrs = append(attrs, "schema_version", schema)
	}
	attrs = append(attrs,
		"data_dir", cfg.DataDir, "listen", cfg.ListenAddr, "domain", cfg.Domain,
		"web_vault", cfg.WebVaultEnabled, "mail", cfg.MailEnabled(), "push", s.Deps.Push != nil,
		"sso", cfg.SSO.Enabled, "sso_only", cfg.SSO.Enabled && cfg.SSO.Only,
		"admin_panel", cfg.AdminToken != "", "signups", cfg.SignupsAllowed,
		"trusted_proxies", len(cfg.TrustedProxies))
	log.Info("starting", attrs...)
	for _, w := range startupWarnings(cfg) {
		log.Warn(w)
	}
}

// startupWarnings lists risky settings. The mail and SSO modules warn about
// their own (clear-text SMTP, unverified certificates, SSO without refresh
// tokens) when they register.
func startupWarnings(cfg *config.Config) []string {
	var out []string
	if cfg.SignupsAllowed && len(cfg.SignupsDomainsAllowed) == 0 {
		out = append(out, "WARDEND_SIGNUPS_ALLOWED is on for every e-mail domain: anyone who can reach the server can create an account; "+
			"turn it off after creating yours, or restrict it with WARDEND_SIGNUPS_DOMAINS_ALLOWED")
	}
	return out
}

// HTTPServer returns an http.Server with the configured limits and timeouts.
// WriteTimeout stays 0: websockets and large downloads are long-lived;
// ReadHeaderTimeout and ReadTimeout bound slow readers of our requests, and
// httpx.WriteProgressTimeout ends a response the client stops reading.
func (s *Server) HTTPServer() *http.Server {
	cfg := s.Deps.Config
	return &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           healthOnlyGate(cfg.DomainPath, s.Handler),
		ConnContext:       connContext,
		ReadHeaderTimeout: cfg.HTTPReadHeaderTimeout,
		ReadTimeout:       cfg.HTTPReadTimeout,
		IdleTimeout:       cfg.HTTPIdleTimeout,
		MaxHeaderBytes:    cfg.HTTPMaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(s.Deps.Log.Handler(), slog.LevelWarn),
	}
}

// Listen opens the configured listen address with the connection cap of
// WARDEND_HTTP_MAX_CONNECTIONS (LimitListener). Serve it with HTTPServer.
func (s *Server) Listen(ctx context.Context) (net.Listener, error) {
	cfg := s.Deps.Config
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	return LimitListener(ln, cfg.HTTPMaxConnections, s.Deps.Log), nil
}

// RunJobs runs the background jobs until ctx is done.
func (s *Server) RunJobs(ctx context.Context) { s.Deps.Jobs.Run(ctx, s.Deps.Log) }

// StartJobs runs the background jobs and services (websocket hub, ...) in
// the background until Shutdown.
func (s *Server) StartJobs() {
	if s.jobsCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.jobsCancel, s.jobsDone = cancel, make(chan struct{})
	go func() {
		defer close(s.jobsDone)
		s.RunJobs(ctx)
	}()
}

// ShutdownTimeouts bound each step of Shutdown on its own, so a step that
// uses up its time cannot leave the next one with an expired deadline (a
// slow download once left the mail drain nothing, dropping queued security
// mails). The HTTP drain before Shutdown has its own budget too
// (WARDEND_HTTP_SHUTDOWN_TIMEOUT, see DrainHTTP).
type ShutdownTimeouts struct {
	Jobs time.Duration // jobs and services: websocket hub, push queue drain (10s by default)
	Mail time.Duration // mail queue drain; WARDEND_SMTP_DRAIN_TIMEOUT also bounds it
	DB   time.Duration // closing the database (SQLite checkpoints its WAL)
}

// DefaultShutdownTimeouts leave room for the push drain (10s by default)
// inside the jobs step and the default mail drain (10s).
var DefaultShutdownTimeouts = ShutdownTimeouts{Jobs: 12 * time.Second, Mail: 12 * time.Second, DB: 5 * time.Second}

// DrainHTTP stops accepting requests and waits up to timeout for in-flight
// ones; then it closes the remaining connections, so that no handler is
// left reading or writing a client while the rest shuts down.
func DrainHTTP(hs *http.Server, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := hs.Shutdown(ctx)
	if err != nil {
		_ = hs.Close() // the error that matters is the drain's
		return fmt.Errorf("HTTP requests still running after %s, connections closed: %w", timeout, err)
	}
	return nil
}

// Shutdown stops the application after the HTTP server stopped accepting
// requests (DrainHTTP): it stops jobs and services (the websocket hub
// closes its connections, which http.Server.Shutdown does not track),
// drains the mail queue, then closes the database, each with its own time
// from t. Order matters: jobs and queued mails may still use the store.
// When jobs do not stop in time the database stays open: closing it under
// a job that is still writing would fail that job half-way, while the
// process exit right after this leaves every transaction either committed
// or not.
func (s *Server) Shutdown(t ShutdownTimeouts) error {
	var errs []error
	jobsStopped := true
	if s.jobsCancel != nil {
		s.jobsCancel()
		timer := time.NewTimer(t.Jobs)
		select {
		case <-s.jobsDone:
		case <-timer.C:
			jobsStopped = false
			errs = append(errs, fmt.Errorf("jobs still running after %s; database left open", t.Jobs))
		}
		timer.Stop()
	}
	if c, ok := s.Deps.Mailer.(mail.Closer); ok {
		ctx, cancel := context.WithTimeout(context.Background(), t.Mail)
		if err := c.Close(ctx); err != nil {
			errs = append(errs, err)
		}
		cancel()
	}
	if !jobsStopped {
		return errors.Join(errs...) // the file store stays open for the same reason
	}
	done := make(chan error, 1)
	go func() { done <- s.Close() }()
	timer := time.NewTimer(t.DB)
	defer timer.Stop()
	select {
	case err := <-done:
		if err != nil {
			errs = append(errs, err)
		}
	case <-timer.C:
		errs = append(errs, fmt.Errorf("database not closed after %s", t.DB))
	}
	return errors.Join(errs...)
}

// Close releases the database and file store.
func (s *Server) Close() error {
	if s.instance != nil {
		s.instance.close()
	}
	if s.files != nil {
		s.files.Close()
	}
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}
