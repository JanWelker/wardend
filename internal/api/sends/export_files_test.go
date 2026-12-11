package sends

import (
	"context"
	"time"

	"github.com/JanWelker/wardend/internal/app"
)

// SetBeforeSendDelete installs f (nil removes it) to run before a Send row
// is deleted; an error from f fails the deletion.
func SetBeforeSendDelete(f func(id string) error) {
	if f == nil {
		beforeSendDelete.Store(nil)
		return
	}
	beforeSendDelete.Store(&f)
}

// SweepFiles runs the orphan file sweep once with the given grace period.
func SweepFiles(ctx context.Context, d *app.Deps, grace time.Duration) error {
	return (&handler{d: d}).sweepSendFiles(ctx, grace)
}
