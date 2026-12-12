package notify

import (
	"context"
	"log/slog"
	"testing"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/db/dbtest"
	"github.com/JanWelker/wardend/internal/store"
)

// "The session is gone" ends the connection; "could not check" (the
// database did not answer) does not, until it happened uncheckedTicks
// times in a row.
func TestRevalidateDistinguishesGoneFromUnchecked(t *testing.T) {
	sqlDB := dbtest.Open(t)
	a := &wsAPI{d: &app.Deps{Store: store.New(sqlDB), Log: slog.New(slog.DiscardHandler)}}
	check := a.revalidate(&conn{user: "00000000-0000-4000-8000-000000000001", device: "d", stamp: "s"})
	if got := check(context.Background()); got != sessionEnded {
		t.Fatalf("unknown user: %v, want sessionEnded", got)
	}
	sqlDB.Close() // every query fails now, as during an outage
	if got := check(context.Background()); got != sessionUnchecked {
		t.Fatalf("database down: %v, want sessionUnchecked", got)
	}
}

func TestRecheckBound(t *testing.T) {
	var r recheckState
	for i := 1; i < uncheckedTicks; i++ {
		if !r.keep(sessionUnchecked) {
			t.Fatalf("closed after %d unanswered checks", i)
		}
	}
	if !r.keep(sessionValid) {
		t.Fatal("valid session closed")
	}
	for i := 1; i < uncheckedTicks; i++ {
		r.keep(sessionUnchecked) // a valid answer restarted the count
	}
	if r.keep(sessionUnchecked) {
		t.Fatalf("still open after %d unanswered checks in a row", uncheckedTicks)
	}
	if (&recheckState{}).keep(sessionEnded) {
		t.Fatal("ended session kept")
	}
}
