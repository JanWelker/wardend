package sends

import (
	"context"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/store"
)

// Purge runs the purge job once with d, for tests in package sends_test.
func Purge(ctx context.Context, d *app.Deps) error {
	return (&handler{d: d}).purge(ctx)
}

// DownloadTTL exposes the download link lifetime.
const DownloadTTL = downloadTTL

// SetBeforeStampCheck installs f (nil removes it) to run inside the write
// transaction of Send writes, right before the security stamp check.
func SetBeforeStampCheck(f func(tx *store.Store, userID string)) {
	if f == nil {
		beforeStampCheck.Store(nil)
		return
	}
	beforeStampCheck.Store(&f)
}
