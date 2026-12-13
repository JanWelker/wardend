package vault

import (
	"context"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/store"
)

// SetBeforeStampCheck installs f (nil removes it) to run inside the write
// transaction of user-owned item writes, right before the security stamp check.
func SetBeforeStampCheck(f func(tx *store.Store, userID string)) {
	if f == nil {
		beforeStampCheck.Store(nil)
		return
	}
	beforeStampCheck.Store(&f)
}

// SetAfterRotationListing installs f (nil removes it) to run after a key
// rotation listed the user's items and before its write transaction starts.
func SetAfterRotationListing(f func(userID string)) {
	if f == nil {
		afterRotationListing.Store(nil)
		return
	}
	afterRotationListing.Store(&f)
}

// PurgePendingAttachments runs the pending-attachment purge job once with
// d, for tests in package vault_test.
func PurgePendingAttachments(ctx context.Context, d *app.Deps) error {
	return (&handler{d: d, pendingAttachmentTTL: 24 * time.Hour}).purgePendingAttachments(ctx)
}

// SetBeforeAccessTx installs f (nil removes it) to run when a write that
// decides on organization access is about to start its transaction.
func SetBeforeAccessTx(f func(userID string)) {
	if f == nil {
		beforeAccessTx.Store(nil)
		return
	}
	beforeAccessTx.Store(&f)
}
