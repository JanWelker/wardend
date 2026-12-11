package sends

import (
	"context"

	"github.com/JanWelker/wardend/internal/app"
)

// Purge runs the purge job once with d, for tests in package sends_test.
func Purge(ctx context.Context, d *app.Deps) error {
	return (&handler{d: d}).purge(ctx)
}

// DownloadTTL exposes the download link lifetime.
const DownloadTTL = downloadTTL
