package admin

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/db"
	"github.com/JanWelker/wardend/internal/httpx"
)

type kv struct{ Key, Value string }

type diagPage struct {
	common
	Info   []kv
	Config []kv
	// SQLiteBackup offers the backup button (SQLite only).
	SQLiteBackup bool
}

// dbFile mirrors server.DBFile (importing internal/server would be a cycle).
const dbFile = "db.sqlite3"

func (h *handler) diagnostics(w http.ResponseWriter, r *http.Request, s *session) error {
	d := h.d
	cfg := d.Config

	version, revision := "unknown", ""
	if bi, ok := debug.ReadBuildInfo(); ok {
		if bi.Main.Version != "" {
			version = bi.Main.Version
		}
		for _, st := range bi.Settings {
			if st.Key == "vcs.revision" && len(st.Value) >= 12 {
				revision = st.Value[:12]
			}
		}
	}
	if revision != "" {
		version += " (" + revision + ")"
	}

	var dbSize int64
	dbName := d.Store.Dialect().String()
	if d.Store.Dialect() == db.Postgres {
		var version string
		dbSize, version, _ = d.Store.AdminPostgresInfo(r.Context())
		dbName += " " + version
	} else {
		for _, suffix := range []string{"", "-wal"} {
			if fi, err := os.Stat(filepath.Join(cfg.DataDir, dbFile+suffix)); err == nil {
				dbSize += fi.Size()
			}
		}
	}
	users, _ := d.Store.CountUsers(r.Context())

	proxied := false
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		for _, p := range cfg.TrustedProxies {
			if p.Contains(ap.Addr().Unmap()) {
				proxied = true
			}
		}
	}
	proxies := "none (the TCP peer address is the client IP)"
	if len(cfg.TrustedProxies) > 0 {
		ps := make([]string, len(cfg.TrustedProxies))
		for i, p := range cfg.TrustedProxies {
			ps[i] = p.String()
		}
		proxies = strings.Join(ps, ", ")
	}

	now := d.Now()
	info := []kv{
		{"Server version", version},
		{"Go version", runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH},
		{"Web vault version", h.webVaultVersion()},
		{"Server time (UTC)", now.UTC().Format(time.RFC3339)},
		{"Uptime", now.Sub(h.start).Round(time.Second).String()},
		{"Database", dbName},
		{"Database size", humanSize(dbSize)},
		{"Users", fmt.Sprint(users)},
		{"Trusted proxies", proxies},
		{"This request came from a trusted proxy", yesNo(proxied)},
		{"Client IP seen for this request", httpxClientIP(r)},
		{"Public URL is https", yesNo(cfg.IsHTTPS())},
		{"Other instances", otherInstances(d.OtherInstance)},
	}
	return h.render(w, http.StatusOK, "diag.html", diagPage{common: h.common(s, "Diagnostics", "diag"), Info: info, Config: h.configSummary(),
		SQLiteBackup: d.Store.Dialect() == db.SQLite})
}

// otherInstances describes the result of the server's check for a second
// instance on the same data directory or database (unsupported).
func otherInstances(status func() string) string {
	if status == nil {
		return "not checked"
	}
	if st := status(); st != "" {
		return "WARNING: " + st + " (more than one instance is not supported)"
	}
	return "none found"
}

func httpxClientIP(r *http.Request) string {
	if s := httpx.ClientIPString(r.Context()); s != "" {
		return s
	}
	return "unknown"
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// secretState describes a secret without revealing any of it.
func secretState(v string) string {
	if v == "" {
		return "not set"
	}
	return "set (redacted)"
}

// configSummary lists the effective configuration. It is an explicit
// allow-list of fields, never a dump of the Config struct, so a secret added
// to Config later cannot leak here by accident.
func (h *handler) configSummary() []kv {
	c := h.d.Config
	list := func(v []string) string {
		if len(v) == 0 {
			return "-"
		}
		return strings.Join(v, ", ")
	}
	rl := func(name string, v float64, burst int) kv { return kv{name, fmt.Sprintf("%g/min, burst %d", v, burst)} }
	return []kv{
		{"Domain", c.Domain},
		{"Data directory", c.DataDir},
		{"Listen address", c.ListenAddr},
		{"Log level", c.LogLevel},
		{"Admin token", secretState(c.AdminToken)},
		{"Admin session lifetime", c.AdminSessionLifetime.String()},
		{"Signups allowed", yesNo(c.SignupsAllowed)},
		{"Signups require verification", yesNo(c.SignupsVerify)},
		{"Signup domain allow-list", list(c.SignupsDomainsAllowed)},
		{"Invitations allowed", yesNo(c.InvitationsAllowed)},
		{"Invitation organization name", c.InvitationOrgName},
		{"Emergency access allowed", yesNo(c.EmergencyAccessAllowed)},
		{"Sends allowed", yesNo(c.SendsAllowed)},
		{"Email change allowed", yesNo(c.EmailChangeAllowed)},
		{"Password hints allowed", yesNo(c.PasswordHintsAllowed)},
		{"Show password hint in response", yesNo(c.ShowPasswordHint)},
		{"Organization creation", list(c.OrgCreationUsers)},
		{"Mail enabled", yesNo(c.MailEnabled())},
		{"SMTP host", c.SMTP.Host},
		{"SMTP port", fmt.Sprint(c.SMTP.Port)},
		{"SMTP security", c.SMTP.Security},
		{"SMTP from", c.SMTP.From},
		{"SMTP username", secretState(c.SMTP.Username)},
		{"SMTP password", secretState(c.SMTP.Password)},
		{"Require device email", yesNo(c.RequireDeviceEmail)},
		{"Password iterations (server)", fmt.Sprint(c.PasswordIterations)},
		{"Client KDF iterations (new accounts)", fmt.Sprint(c.ClientKDFIter)},
		{"Max request body", humanSize(c.MaxJSONBody)},
		{"Max attachment size", humanSize(c.MaxAttachmentSize)},
		{"Max send file size", humanSize(c.MaxSendFileSize)},
		rl("Login rate limit", c.LoginRateLimit.PerMinute, c.LoginRateLimit.Burst),
		rl("Admin rate limit", c.AdminRateLimit.PerMinute, c.AdminRateLimit.Burst),
		rl("Two-factor rate limit", c.TwoFactorRateLimit.PerMinute, c.TwoFactorRateLimit.Burst),
		{"Client IP header", c.ClientIPHeader},
		{"Icon service", c.IconService},
		{"Web vault enabled", yesNo(c.WebVaultEnabled)},
		{"Web vault directory", c.WebVaultDir},
		{"Access token lifetime", c.AccessTokenLifetime.String()},
		{"Refresh token lifetime", c.RefreshTokenLifetime.String()},
		{"Invitation lifetime", c.InvitationLifetime.String()},
	}
}

// webVaultVersion reads the version file shipped with the web vault build, if
// there is one. Only a bounded prefix is read and only a short string is shown.
func (h *handler) webVaultVersion() string {
	cfg := h.d.Config
	if !cfg.WebVaultEnabled {
		return "web vault disabled"
	}
	for _, name := range []string{"vw-version.json", "version.json"} {
		f, err := os.Open(filepath.Join(cfg.WebVaultDir, name)) //nolint:gosec // G304: operator-configured directory joined with a fixed file name
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(f, 4096))
		f.Close()
		var v struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(b, &v) == nil && v.Version != "" && len(v.Version) <= 64 {
			return v.Version
		}
	}
	return "unknown"
}
