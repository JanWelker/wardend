package vault

import (
	"context"
	"time"

	"github.com/JanWelker/wardend/internal/app"
)

// SweepRemovals runs the attachment removal sweep once with the given grace
// period.
func SweepRemovals(ctx context.Context, d *app.Deps, grace time.Duration) error {
	return (&handler{d: d}).sweepRemovals(ctx, grace)
}

// PurgeTrash runs the trash purge job once with d and the given number of
// trash days.
func PurgeTrash(ctx context.Context, d *app.Deps, days int) error {
	return (&handler{d: d, trashDays: days}).purgeTrash(ctx)
}

func setSeam[T any](p interface{ Store(*T) }, f *T) { p.Store(f) }

// SetAfterCipherFilesMarked installs f (nil removes it) to run in a
// deleting transaction after the attachment directories were marked; an
// error fails the transaction.
func SetAfterCipherFilesMarked(f func() error) {
	if f == nil {
		setSeam[func() error](&afterCipherFilesMarked, nil)
		return
	}
	setSeam(&afterCipherFilesMarked, &f)
}

// SetBeforeTrashPurge installs f (nil removes it) to run in the trash purge
// between listing a cipher and deleting it.
func SetBeforeTrashPurge(f func(cipherID string)) {
	if f == nil {
		setSeam[func(string)](&beforeTrashPurge, nil)
		return
	}
	setSeam(&beforeTrashPurge, &f)
}

// SetAfterUploadTx installs f (nil removes it) to replace the result of the
// legacy attachment upload transaction.
func SetAfterUploadTx(f func(error) error) {
	if f == nil {
		setSeam[func(error) error](&afterUploadTx, nil)
		return
	}
	setSeam(&afterUploadTx, &f)
}

// SetBeforeUploadClaim installs f (nil removes it) to run when the file of
// an announced attachment is staged, before its upload is claimed.
func SetBeforeUploadClaim(f func(size int64)) {
	if f == nil {
		setSeam[func(int64)](&beforeUploadClaim, nil)
		return
	}
	setSeam(&beforeUploadClaim, &f)
}

// SetAfterClaimTx installs f (nil removes it) to replace the result of the
// transaction that claims an announced attachment's upload.
func SetAfterClaimTx(f func(error) error) {
	if f == nil {
		setSeam[func(error) error](&afterClaimTx, nil)
		return
	}
	setSeam(&afterClaimTx, &f)
}
