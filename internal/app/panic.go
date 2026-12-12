package app

import (
	"fmt"
	"log/slog"
	"runtime/debug"

	"github.com/JanWelker/wardend/internal/httpx"
)

// Protect runs fn and turns a panic in it into an error-level log line with
// the stack, so that a bug in work running outside a request (icon fetches,
// mail and push delivery, websocket pumps, jobs) cannot end the process the
// way an unrecovered panic in any goroutine does. It reports whether fn
// panicked; callers keep their component usable (release slots, close
// channels) after it returns. httpx.Recover covers request goroutines only.
//
// The panic value goes through httpx.LogErr: it may quote request-supplied
// data (a remote file, a recipient) and must not split or leak into the log.
func Protect(log *slog.Logger, what string, fn func()) (panicked bool) {
	defer func() {
		if v := recover(); v != nil {
			panicked = true
			if log == nil {
				log = slog.Default()
			}
			log.Error("panic recovered", "in", what,
				"panic", httpx.LogErr(fmt.Errorf("%v", v)), "stack", string(debug.Stack()))
		}
	}()
	fn()
	return false
}

// Go runs fn in a new goroutine under Protect.
func Go(log *slog.Logger, what string, fn func()) {
	go Protect(log, what, fn)
}
