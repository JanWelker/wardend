package vault

import (
	"context"
	"time"

	"github.com/JanWelker/wardend/internal/app"
)

// PurgePendingAttachments runs the pending-attachment purge job once with
// d, for tests in package vault_test.
func PurgePendingAttachments(ctx context.Context, d *app.Deps) error {
	return (&handler{d: d, pendingAttachmentTTL: 24 * time.Hour}).purgePendingAttachments(ctx)
}
