// Package storage stores attachment, send and icon files below the data
// directory. All access goes through an os.Root, so no path - even one with
// "..", an absolute path or a symlink - can escape it, and every name is
// additionally validated against a strict pattern before use.
package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/crypto"
)

// Area is a top-level directory below the storage root.
type Area string

// Storage areas.
const (
	Attachments Area = "attachments" // <cipherID>/<attachmentID>
	Sends       Area = "sends"       // <sendID>/<fileID>
	IconCache   Area = "icon_cache"  // <name>
	Temp        Area = "tmp"
	// Removals holds the removal markers (see MarkRemoval): <area>/<dir>.
	Removals Area = "removals"
)

var areas = []Area{Attachments, Sends, IconCache, Temp, Removals}

// ErrTooLarge is returned by Put when the content exceeds maxSize.
var ErrTooLarge = errors.New("file too large")

// ErrInvalidName is returned for names that fail validation.
var ErrInvalidName = errors.New("invalid file name")

// ErrNotFound is returned when a file does not exist.
var ErrNotFound = errors.New("file not found")

// segment allows UUIDs, server-generated tokens and simple icon cache names
// (hostnames with an extension). No separators, no leading dot.
var segment = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,199}$`)

// Files is the file store.
type Files struct {
	root *os.Root
}

// Open opens (creating if needed) dir as the storage root and its areas.
func Open(dir string) (*Files, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create storage dir: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open storage root: %w", err)
	}
	for _, a := range areas {
		if err := root.MkdirAll(string(a), 0o700); err != nil {
			root.Close()
			return nil, fmt.Errorf("create storage area %s: %w", a, err)
		}
	}
	return &Files{root: root}, nil
}

// Close releases the root.
func (f *Files) Close() error { return f.root.Close() }

// rel validates name (one or more "/"-separated segments) and returns the
// path relative to the root.
func rel(area Area, name string) (string, error) {
	ok := false
	for _, a := range areas {
		if a == area {
			ok = true
		}
	}
	if !ok {
		return "", fmt.Errorf("%w: unknown area %q", ErrInvalidName, area)
	}
	parts := strings.Split(name, "/")
	if len(parts) > 3 {
		return "", ErrInvalidName
	}
	for _, p := range parts {
		if !segment.MatchString(p) || p == "." || p == ".." || strings.Contains(p, "..") {
			return "", ErrInvalidName
		}
	}
	return path.Join(string(area), name), nil
}

// Put streams r into area/name, reading at most maxSize bytes. The file is
// written to a temporary name and renamed into place, so readers never see a
// partial file. Returns the number of bytes written.
func (f *Files) Put(ctx context.Context, area Area, name string, r io.Reader, maxSize int64) (int64, error) {
	p, err := rel(area, name)
	if err != nil {
		return 0, err
	}
	if dir := path.Dir(p); dir != string(area) {
		if err := f.root.MkdirAll(dir, 0o700); err != nil {
			return 0, fmt.Errorf("create dir: %w", err)
		}
	}
	tmp := path.Join(string(Temp), crypto.RandomToken(16))
	w, err := f.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, fmt.Errorf("create temp file: %w", err)
	}
	cleanup := func() { _ = w.Close(); _ = f.root.Remove(tmp) } // best effort on the failure path

	n, err := io.Copy(w, &ctxReader{ctx: ctx, r: io.LimitReader(r, maxSize+1)})
	if err != nil {
		cleanup()
		return 0, fmt.Errorf("write file: %w", err)
	}
	if n > maxSize {
		cleanup()
		return 0, ErrTooLarge
	}
	if err := w.Sync(); err != nil {
		cleanup()
		return 0, fmt.Errorf("sync file: %w", err)
	}
	if err := w.Close(); err != nil {
		_ = f.root.Remove(tmp)
		return 0, fmt.Errorf("close file: %w", err)
	}
	if err := f.root.Rename(tmp, p); err != nil {
		_ = f.root.Remove(tmp)
		return 0, fmt.Errorf("rename file: %w", err)
	}
	return n, nil
}

// Open opens area/name for reading. The caller closes the file.
func (f *Files) Open(area Area, name string) (*os.File, int64, error) {
	p, err := rel(area, name)
	if err != nil {
		return nil, 0, err
	}
	fh, err := f.root.Open(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	st, err := fh.Stat()
	if err != nil || !st.Mode().IsRegular() {
		fh.Close()
		return nil, 0, ErrNotFound
	}
	return fh, st.Size(), nil
}

// Size returns the size of area/name.
func (f *Files) Size(area Area, name string) (int64, error) {
	p, err := rel(area, name)
	if err != nil {
		return 0, err
	}
	st, err := f.root.Stat(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	return st.Size(), nil
}

// Delete removes area/name. Deleting a missing file is not an error. Empty
// parent directories inside the area are removed as well.
func (f *Files) Delete(area Area, name string) error {
	p, err := rel(area, name)
	if err != nil {
		return err
	}
	if err := f.root.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if dir := path.Dir(p); dir != string(area) {
		_ = f.root.Remove(dir) // fails harmlessly when not empty
	}
	return nil
}

// DeleteDir removes area/dir and everything below it (e.g. all attachments
// of a cipher).
func (f *Files) DeleteDir(area Area, dir string) error {
	p, err := rel(area, dir)
	if err != nil {
		return err
	}
	if err := f.root.RemoveAll(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// FileInfo describes one file returned by List.
type FileInfo struct {
	Name    string
	Size    int64
	ModTime time.Time
}

// Removal markers record that a directory of Attachments or Sends is to be
// removed: the row it belonged to is being deleted. A marker is written
// before the deleting transaction commits and removed once the directory is
// gone (or the deletion failed), so a marker that is left over names a
// directory whose removal did not finish. The sweeps only ever remove a
// directory that has a marker and whose row is gone; a directory without a
// marker is never removed by a sweep, whatever the database says (an empty
// or older database next to the files must not erase them).

// markerName returns the marker path below Removals for area/dir.
func markerName(area Area, dir string) (string, error) {
	if area != Attachments && area != Sends {
		return "", fmt.Errorf("%w: no removal markers in area %q", ErrInvalidName, area)
	}
	if _, err := rel(area, dir); err != nil || strings.Contains(dir, "/") {
		return "", ErrInvalidName
	}
	return path.Join(string(Removals), string(area), dir), nil
}

// HasDir reports whether area/dir exists.
func (f *Files) HasDir(area Area, dir string) (bool, error) {
	p, err := rel(area, dir)
	if err != nil {
		return false, err
	}
	st, err := f.root.Stat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return st.IsDir(), nil
}

// MarkRemoval writes the removal marker of area/dir. It is not synced: a
// marker lost in a crash only leaves an orphan directory behind.
func (f *Files) MarkRemoval(area Area, dir string) error {
	p, err := markerName(area, dir)
	if err != nil {
		return err
	}
	if err := f.root.MkdirAll(path.Dir(p), 0o700); err != nil {
		return fmt.Errorf("create marker dir: %w", err)
	}
	w, err := f.root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create removal marker: %w", err)
	}
	return w.Close()
}

// UnmarkRemoval removes the removal marker of area/dir; a missing marker is
// not an error.
func (f *Files) UnmarkRemoval(area Area, dir string) error {
	p, err := markerName(area, dir)
	if err != nil {
		return err
	}
	if err := f.root.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// ListRemovals returns the removal markers of area (Name is the directory
// the marker stands for, ModTime when it was written).
func (f *Files) ListRemovals(area Area) ([]FileInfo, error) {
	p, err := markerName(area, "x")
	if err != nil {
		return nil, err
	}
	d, err := f.root.Open(path.Dir(p))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer d.Close()
	ents, err := d.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var out []FileInfo
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, FileInfo{Name: e.Name(), ModTime: fi.ModTime()})
	}
	return out, nil
}

// List returns the regular files directly inside area (no recursion). It is
// used by purge jobs, for example the icon cache.
func (f *Files) List(area Area) ([]FileInfo, error) {
	if _, err := rel(area, "x"); err != nil {
		return nil, err
	}
	d, err := f.root.Open(string(area))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	ents, err := d.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var out []FileInfo
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, FileInfo{Name: e.Name(), Size: fi.Size(), ModTime: fi.ModTime()})
	}
	return out, nil
}
