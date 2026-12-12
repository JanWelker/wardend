package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/JanWelker/wardend/internal/httpx"
)

// compensateTimeout bounds an undo step after a failed request.
const compensateTimeout = 10 * time.Second

// Compensate runs undo, the clean-up after a request failed half-way (a
// user created for an invitation that could not be mailed, a Send whose
// file was refused). The usual cause of the failure, a client that hung up
// or a deadline, has cancelled ctx too, so undo gets a context that keeps
// ctx's values but not its cancellation, bounded by its own timeout. A
// failed undo is logged at warn: it leaves a row behind that someone may
// have to remove.
func Compensate(ctx context.Context, log *slog.Logger, what string, undo func(context.Context) error) {
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), compensateTimeout)
	defer cancel()
	if err := undo(uctx); err != nil {
		if log == nil {
			log = slog.Default()
		}
		log.WarnContext(uctx, "undo after a failed request did not complete", "undo", what, "err", httpx.LogErr(err))
	}
}
