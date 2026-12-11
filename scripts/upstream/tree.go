package main

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"
)

// The agent's working tree leaves the job it ran in only as a tar of regular
// files, written and read by this code. Nothing else of that job (its .git,
// its binaries, its symlinks) reaches the job that computes the patch.

// TreeLimits caps what a packed tree may contain.
type TreeLimits struct {
	MaxFileBytes  int64
	MaxTotalBytes int64
	MaxFiles      int
}

func DefaultTreeLimits() TreeLimits {
	return TreeLimits{MaxFileBytes: 2 << 20, MaxTotalBytes: 64 << 20, MaxFiles: 20_000}
}

// Skipped records a file of the working tree that was not packed. The job
// that makes the patch fails if a skipped path is tracked in the base commit
// (the agent replaced a tracked file with a symlink, a huge file, ...).
type Skipped struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// PackReport is written next to the tar.
type PackReport struct {
	Files   int       `json:"files"`
	Bytes   int64     `json:"bytes"`
	Skipped []Skipped `json:"skipped"`
}

// validTreeName reports whether name may appear in a packed tree: a clean,
// relative, slash-separated UTF-8 path without control characters,
// backslashes, empty, "." or ".." elements, and no element that is ".git" in
// any letter case.
func validTreeName(name string) error {
	switch {
	case name == "" || len(name) > 1024:
		return errors.New("empty or too long")
	case !utf8.ValidString(name):
		return errors.New("not UTF-8")
	case strings.HasPrefix(name, "/"):
		return errors.New("absolute")
	case path.Clean(name) != name:
		return errors.New("not clean")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return errors.New("control character or backslash")
		}
	}
	for _, el := range strings.Split(name, "/") {
		if el == "" || el == "." || el == ".." {
			return errors.New("path traversal")
		}
		if strings.EqualFold(el, ".git") {
			return errors.New(".git element")
		}
	}
	return nil
}

// PackTree writes the regular files below src into a tar at tarPath. The
// directory named exclude (relative to src) and every directory named .git
// are skipped. Symlinks, devices, FIFOs, sockets, files with invalid names and
// files over the per-file cap are not packed but listed in the report.
// Exceeding the file count or total size fails: the tree is then not what an
// agent port should produce.
func PackTree(src, exclude, tarPath string, lim TreeLimits) (*PackReport, error) {
	src, err := filepath.Abs(src)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(tarPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: operator-supplied output path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	rep := &PackReport{Skipped: []Skipped{}}
	exclude = filepath.ToSlash(filepath.Clean(exclude))

	walkErr := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == src {
			return nil
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == exclude || strings.EqualFold(d.Name(), ".git") {
				return fs.SkipDir
			}
			return nil
		}
		if strings.EqualFold(d.Name(), ".git") { // a .git file (worktree/submodule pointer)
			rep.Skipped = append(rep.Skipped, Skipped{rel, ".git file"})
			return nil
		}
		if nameErr := validTreeName(rel); nameErr != nil {
			rep.Skipped = append(rep.Skipped, Skipped{rel, "invalid name: " + nameErr.Error()})
			return nil //nolint:nilerr // reported in the pack report, not fatal
		}
		if !d.Type().IsRegular() {
			rep.Skipped = append(rep.Skipped, Skipped{rel, "not a regular file (" + d.Type().String() + ")"})
			return nil
		}
		return packFile(tw, p, rel, lim, rep)
	})
	if walkErr != nil {
		return nil, walkErr
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return rep, f.Close()
}

func packFile(tw *tar.Writer, p, rel string, lim TreeLimits, rep *PackReport) error {
	// O_NOFOLLOW + fstat: the entry is checked on the opened file, so a file
	// swapped for a symlink after the walk is not followed.
	fd, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: walking the tree is the job
	if err != nil {
		rep.Skipped = append(rep.Skipped, Skipped{rel, "cannot open: not a regular file"})
		return nil //nolint:nilerr // reported, not fatal
	}
	defer fd.Close()
	st, err := fd.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		rep.Skipped = append(rep.Skipped, Skipped{rel, "not a regular file"})
		return nil
	}
	if st.Size() > lim.MaxFileBytes {
		rep.Skipped = append(rep.Skipped, Skipped{rel, fmt.Sprintf("larger than %d bytes", lim.MaxFileBytes)})
		return nil
	}
	if rep.Files+1 > lim.MaxFiles {
		return fmt.Errorf("tree has more than %d files", lim.MaxFiles)
	}
	if rep.Bytes+st.Size() > lim.MaxTotalBytes {
		return fmt.Errorf("tree is larger than %d bytes", lim.MaxTotalBytes)
	}
	mode := int64(0o644)
	if st.Mode().Perm()&0o111 != 0 {
		mode = 0o755 // kept so that the guard can refuse it
	}
	hdr := &tar.Header{Typeflag: tar.TypeReg, Name: rel, Size: st.Size(), Mode: mode, Format: tar.FormatPAX}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	// Exactly Size bytes: a file that grows or shrinks meanwhile fails the pack.
	if _, err := io.CopyN(tw, fd, st.Size()); err != nil {
		return fmt.Errorf("%s: %w", rel, err)
	}
	rep.Files++
	rep.Bytes += st.Size()
	return nil
}

// ExtractTree unpacks a tar written by PackTree into dir, which must contain
// nothing but (optionally) a .git directory. Every entry must be a regular
// file with a valid name; anything else fails the whole extraction. Files are
// created through os.Root, never overwrite, and get mode 0644 or 0755.
func ExtractTree(tarPath, dir string, lim TreeLimits) (files int, err error) {
	f, err := os.Open(tarPath) //nolint:gosec // G304: operator-supplied input path
	if err != nil {
		return 0, err
	}
	defer f.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	tr := tar.NewReader(f)
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return files, nil
		}
		if err != nil {
			return files, err
		}
		if hdr.Typeflag != tar.TypeReg {
			return files, fmt.Errorf("tar entry %q: type %q is not a regular file", hdr.Name, hdr.Typeflag)
		}
		if err := validTreeName(hdr.Name); err != nil {
			return files, fmt.Errorf("tar entry %q: %w", hdr.Name, err)
		}
		if hdr.Size < 0 || hdr.Size > lim.MaxFileBytes {
			return files, fmt.Errorf("tar entry %q: size %d over the limit", hdr.Name, hdr.Size)
		}
		total += hdr.Size
		files++
		if total > lim.MaxTotalBytes || files > lim.MaxFiles {
			return files, fmt.Errorf("tar exceeds the size or file count limit")
		}
		mode := os.FileMode(0o644)
		if hdr.Mode&0o111 != 0 {
			mode = 0o755
		}
		if d := path.Dir(hdr.Name); d != "." {
			if err := root.MkdirAll(d, 0o755); err != nil {
				return files, fmt.Errorf("tar entry %q: %w", hdr.Name, err)
			}
		}
		out, err := root.OpenFile(hdr.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return files, fmt.Errorf("tar entry %q: %w", hdr.Name, err)
		}
		_, cerr := io.CopyN(out, tr, hdr.Size)
		if err := out.Close(); cerr == nil {
			cerr = err
		}
		if cerr != nil {
			return files, fmt.Errorf("tar entry %q: %w", hdr.Name, cerr)
		}
		// The umask may have dropped bits; set the intended mode exactly.
		if err := root.Chmod(hdr.Name, mode); err != nil {
			return files, err
		}
	}
}

// CopyRegular copies src to dst if src is a regular file (not a symlink) of
// at most limit bytes. A missing file is not an error (ok=false).
func CopyRegular(src, dst string, limit int64) (ok bool, err error) {
	fd, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: operator-supplied path
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%s: not a readable regular file: %w", src, err)
	}
	defer fd.Close()
	st, err := fd.Stat()
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, fmt.Errorf("%s: not a regular file", src)
	}
	b, err := io.ReadAll(io.LimitReader(fd, limit))
	if err != nil {
		return false, err
	}
	return true, os.WriteFile(dst, b, 0o600) //nolint:gosec // G703: operator-supplied output path
}
