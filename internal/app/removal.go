package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/storage"
)

// Removal is the removal of file directories (attachments of a cipher, the
// file of a Send) whose rows a transaction is deleting. Files cannot be
// rolled back, so the order is:
//
//  1. before the commit (inside the transaction, once nothing can refuse
//     any more): d.PrepareRemoval writes a removal marker per directory;
//  2. after a successful commit: Done removes the directories and their
//     markers;
//  3. after a failure, including a commit whose result is unknown: Cancel
//     removes the markers and keeps the files.
//
// A marker that is left over (crash, failed removal) is handled by
// SweepRemovals, which removes the directory only when its row is gone.
// The nil *Removal is valid and does nothing.
type Removal struct {
	files Files
	log   *slog.Logger
	area  storage.Area
	dirs  []string
}

// PrepareRemoval marks the existing directories among dirs of area for
// removal. A directory that does not exist is left out (nothing to remove).
// Failing to write a marker does not fail the caller: the directory is
// still removed after the commit, and if that fails too it stays as an
// orphan, which costs space but loses nothing.
func (d *Deps) PrepareRemoval(area storage.Area, dirs ...string) *Removal {
	r := &Removal{files: d.Files, log: d.Log, area: area}
	for _, dir := range dirs {
		ok, err := d.Files.HasDir(area, dir)
		if err == nil && !ok {
			continue
		}
		if err := d.Files.MarkRemoval(area, dir); err != nil {
			d.Log.Warn("writing removal marker failed", "area", string(area), "err", httpx.LogErr(err))
		}
		r.dirs = append(r.dirs, dir)
	}
	return r
}

// Done removes the directories; call it only after the deleting
// transaction committed. A directory that cannot be removed keeps its
// marker for SweepRemovals.
func (r *Removal) Done() {
	if r == nil {
		return
	}
	for _, dir := range r.dirs {
		if err := r.files.DeleteDir(r.area, dir); err != nil {
			r.log.Warn("removing files failed", "area", string(r.area), "dir", dir, "err", httpx.LogErr(err))
			continue
		}
		if err := r.files.UnmarkRemoval(r.area, dir); err != nil {
			r.log.Warn("removing removal marker failed", "area", string(r.area), "err", httpx.LogErr(err))
		}
	}
}

// Cancel keeps the directories and drops their markers; call it when the
// deletion failed or its outcome is unknown. A marker that cannot be
// removed is dropped by SweepRemovals once it sees the row still exists.
func (r *Removal) Cancel() {
	if r == nil {
		return
	}
	for _, dir := range r.dirs {
		if err := r.files.UnmarkRemoval(r.area, dir); err != nil {
			r.log.Warn("removing removal marker failed", "area", string(r.area), "err", httpx.LogErr(err))
		}
	}
}

// Removals is a list of Removal that are done or cancelled together.
type Removals []*Removal

// Done runs Done on each.
func (rs Removals) Done() {
	for _, r := range rs {
		r.Done()
	}
}

// Cancel runs Cancel on each.
func (rs Removals) Cancel() {
	for _, r := range rs {
		r.Cancel()
	}
}

// RemovalGrace is how old a removal marker must be before SweepRemovals
// looks at it. It is not needed for safety (a marker only leads to a
// removal once its row is gone); it keeps the sweep away from deletions
// that are still running.
const RemovalGrace = time.Hour

// SweepRemovals finishes removals that a crash or a failed removal left
// behind. It looks only at directories with a removal marker older than
// grace (by the wall clock of the file system) and asks exists whether the
// row the directory belongs to is still there:
//
//   - gone: the deletion committed, the directory is removed, then the
//     marker;
//   - still there: the deletion was refused or rolled back (or an older
//     database was restored), the marker is dropped and the files stay;
//   - error: the sweep stops and removes nothing more.
//
// A directory without a marker is never touched, so an empty, wrong or
// older database next to the data directory cannot make the sweep erase
// files.
func (d *Deps) SweepRemovals(ctx context.Context, area storage.Area, grace time.Duration,
	exists func(ctx context.Context, id string) (bool, error)) error {
	marks, err := d.Files.ListRemovals(area)
	if err != nil {
		return err
	}
	for _, m := range marks {
		if err := ctx.Err(); err != nil {
			return err
		}
		if time.Since(m.ModTime) < grace {
			continue
		}
		ok, err := exists(ctx, m.Name)
		if err != nil {
			return err
		}
		if !ok {
			if err := d.Files.DeleteDir(area, m.Name); err != nil {
				d.Log.Warn("sweep: removing files failed", "area", string(area), "err", httpx.LogErr(err))
				continue
			}
		}
		if err := d.Files.UnmarkRemoval(area, m.Name); err != nil {
			d.Log.Warn("sweep: removing removal marker failed", "area", string(area), "err", httpx.LogErr(err))
		}
	}
	return nil
}
