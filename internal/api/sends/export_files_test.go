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

// SetBeforePurgeOne installs f (nil removes it) to run in the purge job
// between listing a send and deleting it.
func SetBeforePurgeOne(f func(id string)) {
	if f == nil {
		beforePurgeOne.Store(nil)
		return
	}
	beforePurgeOne.Store(&f)
}

// SetAfterUploadTx installs f (nil removes it) to replace the result of an
// upload's write transaction.
func SetAfterUploadTx(f func(error) error) {
	if f == nil {
		afterUploadTxSeam.Store(nil)
		return
	}
	afterUploadTxSeam.Store(&f)
}

// SweepRemovals runs the Send file removal sweep once with the given grace
// period.
func SweepRemovals(ctx context.Context, d *app.Deps, grace time.Duration) error {
	return (&handler{d: d}).sweepRemovals(ctx, grace)
}

// SetBeforeFileClaim installs f (nil removes it) to run when the file of a
// v2 upload is staged, before the upload is recorded.
func SetBeforeFileClaim(f func(size int64)) {
	if f == nil {
		beforeFileClaim.Store(nil)
		return
	}
	beforeFileClaim.Store(&f)
}
