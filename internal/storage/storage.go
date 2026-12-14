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
	"sync"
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
	// mu guards active, the staging files this process is writing (see
	// SweepStaging).
	mu     sync.Mutex
	active map[string]struct{}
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
	return &Files{root: root, active: map[string]struct{}{}}, nil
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

// Put streams r into area/name, reading at most maxSize bytes: Stage
// followed by Commit. Readers never see a partial file. Returns the number
// of bytes written. Use Stage instead when the file may only take its place
// after a decision that can still fail (an upload that has to be claimed in
// the database first).
func (f *Files) Put(ctx context.Context, area Area, name string, r io.Reader, maxSize int64) (int64, error) {
	st, err := f.Stage(ctx, area, name, r, maxSize)
	if err != nil {
		return 0, err
	}
	if err := st.Commit(); err != nil {
		st.Discard()
		return 0, err
	}
	return st.Size(), nil
}

// Staged is a file written by Stage that has not taken its place yet. It
// lives under a random name in the Temp area, which belongs to this upload
// alone: nothing else reads it, and Discard may always remove it. Exactly
// one of Commit, CommitIfAbsent or Discard ends it (Discard after a failed
// commit is allowed and removes what is left).
type Staged struct {
	f    *Files
	tmp  string
	dst  string
	size int64
	mu   sync.Mutex
	done bool
}

// Stage streams r into a new staging file for area/name, reading at most
// maxSize bytes, and syncs it. Nothing is written at area/name until Commit.
// ErrTooLarge when r holds more than maxSize bytes.
func (f *Files) Stage(ctx context.Context, area Area, name string, r io.Reader, maxSize int64) (*Staged, error) {
	p, err := rel(area, name)
	if err != nil {
		return nil, err
	}
	tok := crypto.RandomToken(16)
	tmp := path.Join(string(Temp), stagingPrefix+tok)
	f.track(tmp, true)
	w, err := f.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		f.track(tmp, false)
		return nil, fmt.Errorf("create staging file: %w", err)
	}
	st := &Staged{f: f, tmp: tmp, dst: p}
	n, err := io.Copy(w, &ctxReader{ctx: ctx, r: io.LimitReader(r, maxSize+1)})
	if err == nil && n > maxSize {
		err = ErrTooLarge
	}
	if err == nil {
		if err = w.Sync(); err != nil {
			err = fmt.Errorf("sync file: %w", err)
		}
	} else if !errors.Is(err, ErrTooLarge) {
		err = fmt.Errorf("write file: %w", err)
	}
	if cerr := w.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("close file: %w", cerr)
	}
	if err != nil {
		st.Discard()
		return nil, err
	}
	st.size = n
	return st, nil
}

// Size is the number of bytes staged.
func (s *Staged) Size() int64 { return s.size }

// Commit moves the staged file to its name, replacing a file that is there.
// Call it only once the file is certainly wanted there (the upload was
// claimed in the database). After a failed Commit, call Discard.
func (s *Staged) Commit() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return errors.New("staged file already committed or discarded")
	}
	if err := s.f.mkdirParent(s.dst); err != nil {
		return err
	}
	if err := s.f.root.Rename(s.tmp, s.dst); err != nil {
		return fmt.Errorf("rename file: %w", err)
	}
	s.done = true
	s.f.track(s.tmp, false)
	return nil
}

// ErrExists is returned by CommitIfAbsent when the name already holds a
// file.
var ErrExists = errors.New("file exists")

// CommitIfAbsent is Commit that never replaces a file: it links the staged
// file to its name, which fails with ErrExists when a file is there, and
// then removes the staging name. For an upload whose claim cannot be told
// apart from another upload's claim (a commit with an unknown outcome):
// the claimed upload either placed its file already (this one is not
// placed) or will replace this one when it does.
func (s *Staged) CommitIfAbsent() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return errors.New("staged file already committed or discarded")
	}
	if err := s.f.mkdirParent(s.dst); err != nil {
		return err
	}
	if err := s.f.root.Link(s.tmp, s.dst); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrExists
		}
		return fmt.Errorf("link file: %w", err)
	}
	s.done = true
	_ = s.f.root.Remove(s.tmp) // the file is in place; a left-over staging name is swept
	s.f.track(s.tmp, false)
	return nil
}

// Discard removes the staging file. It never touches the file's final
// name, so it is safe whatever the database says. A nil *Staged and a
// committed one are no-ops.
func (s *Staged) Discard() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return
	}
	s.done = true
	_ = s.f.root.Remove(s.tmp) // best effort: a file left behind is swept by SweepStaging
	s.f.track(s.tmp, false)
}

func (f *Files) mkdirParent(p string) error {
	if dir := path.Dir(p); !isArea(dir) {
		if err := f.root.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create dir: %w", err)
		}
	}
	return nil
}

func isArea(p string) bool {
	for _, a := range areas {
		if string(a) == p {
			return true
		}
	}
	return false
}

// stagingPrefix starts the name of every staging file in Temp.
const stagingPrefix = "staging-"

// StagingGrace is how long a staging file must be left unchanged before
// SweepStaging removes it. Writing a file updates its modification time,
// and an upload reads its body within WARDEND_HTTP_READ_TIMEOUT (at most
// 24 hours) and then only waits for one database transaction before the
// file is committed or discarded, so a staging file untouched for longer
// belongs to no running upload of any instance sharing the data directory.
const StagingGrace = 25 * time.Hour

// track records the staging files this process is writing, so that
// SweepStaging never removes one of them whatever its age.
func (f *Files) track(tmp string, active bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if active {
		f.active[tmp] = struct{}{}
	} else {
		delete(f.active, tmp)
	}
}

// SweepStaging removes the staging files that a crash or a failed removal
// left in the Temp area: those not modified for grace and not in use by
// this process. It returns how many it removed. Removing a staging file
// never loses data a row refers to: rows only ever name final paths.
func (f *Files) SweepStaging(ctx context.Context, grace time.Duration) (int, error) {
	d, err := f.root.Open(string(Temp))
	if err != nil {
		return 0, err
	}
	ents, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, e := range ents {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		// Every regular file in Temp is a staging file (older versions
		// named them without the prefix).
		if !e.Type().IsRegular() {
			continue
		}
		p := path.Join(string(Temp), e.Name())
		// Stat again, under the lock that guards the active set: a file
		// that was just created is in the set before it exists.
		f.mu.Lock()
		_, inUse := f.active[p]
		st, err := f.root.Stat(p)
		if inUse || err != nil || time.Since(st.ModTime()) < grace {
			f.mu.Unlock()
			continue
		}
		err = f.root.Remove(p)
		f.mu.Unlock()
		if err == nil {
			removed++
		}
	}
	return removed, nil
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
