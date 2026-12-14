package server

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/db/dbtest"
)

func guard(t *testing.T, dataDir, url string, log *bytes.Buffer) *instanceGuard {
	t.Helper()
	g, err := newInstanceGuard(slog.New(slog.NewTextHandler(log, nil)), dataDir, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	g.check(context.Background())
	return g
}

// Two instances on one data directory: the second finds the first and logs
// it at error level once; when the first stops, the warning ends.
func TestInstanceGuardDataDirectory(t *testing.T) {
	dir := t.TempDir()
	var log1, log2 bytes.Buffer
	first := guard(t, dir, "", &log1)
	second := guard(t, dir, "", &log2)
	if first.status() != "" {
		t.Fatalf("first instance: %q", first.status())
	}
	if !strings.Contains(second.status(), "data directory") || !strings.Contains(log2.String(), "level=ERROR") {
		t.Fatalf("second instance: %q, log %q", second.status(), log2.String())
	}
	second.check(context.Background())
	if strings.Count(log2.String(), "level=ERROR") != 1 {
		t.Fatalf("the same finding logged again: %q", log2.String())
	}
	first.close()
	second.check(context.Background())
	if second.status() != "" {
		t.Fatalf("after the first stopped: %q", second.status())
	}
}

// On PostgreSQL two instances with separate data directories on one database
// (schema) find each other through the instance lock.
func TestInstanceGuardPostgres(t *testing.T) {
	if !dbtest.Postgres() {
		t.Skip("PostgreSQL only")
	}
	url := dbtest.SchemaURL(t)
	var log1, log2 bytes.Buffer
	first := guard(t, t.TempDir(), url, &log1)
	second := guard(t, t.TempDir(), url, &log2)
	if first.status() != "" {
		t.Fatalf("first instance: %q (log %q)", first.status(), log1.String())
	}
	if second.status() != "another instance uses the same database" {
		t.Fatalf("second instance: %q (log %q)", second.status(), log2.String())
	}
	first.close()
	// PostgreSQL releases a session's locks when its backend exits, which is
	// shortly after the client closed the connection, not at once.
	deadline := time.Now().Add(10 * time.Second)
	for {
		second.check(context.Background())
		if second.status() == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the first stopped: %q (log %q)", second.status(), log2.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Another schema of the same database is another installation.
	third := guard(t, t.TempDir(), dbtest.SchemaURL(t), &bytes.Buffer{})
	if third.status() != "" {
		t.Fatalf("instance on another schema: %q", third.status())
	}
}
