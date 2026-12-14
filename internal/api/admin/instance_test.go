package admin_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// A second instance on the same data directory (and database) is reported
// on the diagnostics page of the instance that found it, until the first
// one is gone.
func TestDiagnosticsReportSecondInstance(t *testing.T) {
	first := newSrv(t)
	second := newSrv(t, func(c *config.Config) {
		c.DataDir = first.Config.DataDir
		c.DatabaseURL = first.Config.DatabaseURL
	})
	page := func(srv *testutil.Server) string {
		t.Helper()
		b := newBrowser(t, srv)
		b.mustLogin()
		resp, body := b.do(http.MethodGet, "/admin/diagnostics", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("diagnostics: %d", resp.StatusCode)
		}
		return body
	}
	if body := page(first); !strings.Contains(body, "none found") || strings.Contains(body, "another instance") {
		t.Fatal("the first instance reports another instance")
	}
	if body := page(second); !strings.Contains(body, "another instance uses the same data directory") {
		t.Fatal("the second instance does not report the first")
	}
	if err := first.App.Close(); err != nil {
		t.Fatal(err)
	}
	second.App.CheckInstance(context.Background())
	if body := page(second); !strings.Contains(body, "none found") {
		t.Fatal("the warning stays after the other instance stopped")
	}
}
