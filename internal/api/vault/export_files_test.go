package vault

import (
	"context"
	"time"

	"github.com/JanWelker/wardend/internal/app"
)

// SweepAttachmentFiles runs the orphan attachment sweep once with the given
// grace period.
func SweepAttachmentFiles(ctx context.Context, d *app.Deps, grace time.Duration) error {
	return (&handler{d: d}).sweepAttachmentFiles(ctx, grace)
}
