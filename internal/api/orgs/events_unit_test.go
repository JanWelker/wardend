package orgs

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/clock"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/db"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// An identity without a device (no such token today, but auth.Device may be
// nil) must not crash the event upload.
func TestCollectEventsWithoutDevice(t *testing.T) {
	d, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "e.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	now := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	st := store.New(d)
	u := &model.User{ID: crypto.NewUUID(), Enabled: true, CreatedAt: now, UpdatedAt: now, Email: "a@example.com",
		PasswordHash: []byte{1}, Salt: []byte{2}, PasswordIterations: 1000, SecurityStamp: "s", ClientKDFIter: 600000}
	if err := st.CreateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	h := &handler{
		d: &app.Deps{Config: &config.Config{MaxJSONBody: 1 << 20}, Store: st, Clock: clock.NewFake(now),
			Log: slog.New(slog.NewTextHandler(io.Discard, nil))},
		cfg: modConfig{events: true},
	}
	body := `[{"type":1007,"date":"` + now.Format(time.RFC3339) + `"}]`
	r := httptest.NewRequest(http.MethodPost, "/events/collect", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(auth.WithIdentity(r.Context(), &auth.Identity{User: u}))
	w := httptest.NewRecorder()
	if err := h.collectEvents(w, r); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK && w.Code != http.StatusNoContent {
		t.Fatalf("status %d", w.Code)
	}
}
