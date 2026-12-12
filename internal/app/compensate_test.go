package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

type ctxKeyT struct{}

// The undo after a failed request runs even though the request's context
// was cancelled (the client hung up), keeps the context's values, and a
// failure is logged instead of dropped.
func TestCompensateOutlivesCancelledRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKeyT{}, "device"))
	cancel()
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	ran := false
	Compensate(ctx, log, "remove x", func(uctx context.Context) error {
		ran = true
		if uctx.Err() != nil {
			t.Errorf("undo got a cancelled context: %v", uctx.Err())
		}
		if _, ok := uctx.Deadline(); !ok {
			t.Error("undo has no deadline")
		}
		if uctx.Value(ctxKeyT{}) != "device" {
			t.Error("request values lost")
		}
		return nil
	})
	if !ran || buf.Len() != 0 {
		t.Fatalf("ran=%v log=%q", ran, buf.String())
	}
	Compensate(ctx, log, "remove x", func(context.Context) error { return errors.New("database is locked") })
	if out := buf.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "undo=\"remove x\"") {
		t.Fatalf("failed undo not logged: %q", out)
	}
}
