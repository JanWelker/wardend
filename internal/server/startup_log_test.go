package server

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
)

// The startup line says what runs where, once, at info, and never the
// database URL or another secret.
func TestLogStartup(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.Load(config.MapLookup(map[string]string{
		"WARDEND_DOMAIN": "https://vault.example.com", "WARDEND_DATA_DIR": dir,
		"WARDEND_SIGNUPS_ALLOWED": "true",
		"WARDEND_ADMIN_TOKEN":     "$argon2id$v=19$m=65540,t=3,p=4$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
	}))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Version, cfg.Commit = "1.2.3", "abc123"
	var buf bytes.Buffer
	s, err := New(context.Background(), cfg, Options{Log: slog.New(slog.NewTextHandler(&buf, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	buf.Reset()
	s.LogStartup(context.Background())
	out := buf.String()
	for _, want := range []string{"level=INFO msg=starting", "version=1.2.3", "commit=abc123", "database=SQLite",
		"sqlite_path=" + dir, "schema_version=", "data_dir=", "listen=", "domain=https://vault.example.com",
		"mail=false", "push=false", "sso=false", "admin_panel=true", "signups=true",
		"level=WARN", "WARDEND_SIGNUPS_ALLOWED"} {
		if !strings.Contains(out, want) {
			t.Errorf("startup log lacks %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "msg=starting") != 1 || strings.Contains(out, "argon2id") {
		t.Errorf("unexpected startup log:\n%s", out)
	}

	// PostgreSQL: host and database name, never the URL with its password.
	cfg.DatabaseURL = "postgres://wardend:s3cretpw@db.example.internal:5432/vault?sslmode=require"
	buf.Reset()
	s.LogStartup(context.Background())
	out = buf.String()
	if !strings.Contains(out, "postgres_host=db.example.internal") || !strings.Contains(out, "postgres_database=vault") {
		t.Errorf("PostgreSQL location missing:\n%s", out)
	}
	if strings.Contains(out, "s3cretpw") || strings.Contains(out, "postgres://") {
		t.Errorf("database URL or password logged:\n%s", out)
	}
}
