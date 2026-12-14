package storage

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newFiles(t *testing.T) (files *Files, dir string) {
	t.Helper()
	dir = t.TempDir()
	f, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, dir
}

func TestPutOpenDelete(t *testing.T) {
	f, _ := newFiles(t)
	ctx := context.Background()
	name := "6f1c1f9e-6b4b-4e2c-9d5c-8a4a1e0b7c11/0b7c11aa-1111-4e2c-9d5c-8a4a1e0b7c11"
	n, err := f.Put(ctx, Attachments, name, strings.NewReader("hello"), 10)
	if err != nil || n != 5 {
		t.Fatalf("Put = %d, %v", n, err)
	}
	fh, size, err := f.Open(Attachments, name)
	if err != nil || size != 5 {
		t.Fatalf("Open = %d, %v", size, err)
	}
	b, _ := io.ReadAll(fh)
	fh.Close()
	if string(b) != "hello" {
		t.Fatalf("content %q", b)
	}
	if s, err := f.Size(Attachments, name); err != nil || s != 5 {
		t.Fatalf("Size = %d, %v", s, err)
	}
	if err := f.Delete(Attachments, name); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.Open(Attachments, name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if err := f.Delete(Attachments, name); err != nil {
		t.Fatalf("deleting missing file: %v", err)
	}
}

func TestPutTooLarge(t *testing.T) {
	f, dir := newFiles(t)
	_, err := f.Put(context.Background(), Sends, "abc", strings.NewReader("0123456789"), 9)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "sends", "abc")); !os.IsNotExist(err) {
		t.Fatal("oversized file left behind")
	}
	tmp, _ := os.ReadDir(filepath.Join(dir, "tmp"))
	if len(tmp) != 0 {
		t.Fatal("temp file left behind")
	}
	// Exactly at the limit is fine.
	if _, err := f.Put(context.Background(), Sends, "abc", strings.NewReader("012345678"), 9); err != nil {
		t.Fatal(err)
	}
}

func TestPathTraversalRejected(t *testing.T) {
	f, _ := newFiles(t)
	bad := []string{"", ".", "..", "../x", "a/../../x", "/etc/passwd", "a//b", "a/./b", ".hidden", "a\\..\\b",
		"a b", "a/b/c/d", "x\x00y", strings.Repeat("a", 201), "..a", "a..b"}
	for _, name := range bad {
		if _, err := f.Put(context.Background(), Attachments, name, strings.NewReader("x"), 10); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Put(%q) err = %v, want ErrInvalidName", name, err)
		}
		if _, _, err := f.Open(Attachments, name); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Open(%q) err = %v", name, err)
		}
	}
	if _, err := f.Put(context.Background(), Area("../etc"), "x", strings.NewReader("x"), 10); !errors.Is(err, ErrInvalidName) {
		t.Errorf("unknown area accepted: %v", err)
	}
}

func TestSymlinkEscapeBlocked(t *testing.T) {
	f, dir := newFiles(t)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600)
	if err := os.Symlink(outside, filepath.Join(dir, "attachments", "evil")); err != nil {
		t.Skip("symlinks unsupported")
	}
	if _, _, err := f.Open(Attachments, "evil/secret"); err == nil {
		t.Fatal("followed symlink out of root")
	}
	if _, err := f.Put(context.Background(), Attachments, "evil/new", strings.NewReader("x"), 10); err == nil {
		t.Fatal("wrote through symlink out of root")
	}
}

func TestDeleteDir(t *testing.T) {
	f, _ := newFiles(t)
	ctx := context.Background()
	f.Put(ctx, Attachments, "c1/a1", strings.NewReader("1"), 10)
	f.Put(ctx, Attachments, "c1/a2", strings.NewReader("2"), 10)
	if err := f.DeleteDir(Attachments, "c1"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Size(Attachments, "c1/a1"); !errors.Is(err, ErrNotFound) {
		t.Fatal("file survived DeleteDir")
	}
}

func TestPutCancelled(t *testing.T) {
	f, _ := newFiles(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.Put(ctx, Temp, "x", strings.NewReader("data"), 10); err == nil {
		t.Fatal("cancelled put succeeded")
	}
}

// A staged file is invisible at its name until Commit; Discard removes it
// and leaves the name alone.
func TestStageCommitDiscard(t *testing.T) {
	f, dir := newFiles(t)
	ctx := context.Background()
	const name = "6f1c1f9e-6b4b-4e2c-9d5c-8a4a1e0b7c11/0b7c11aa-1111-4e2c-9d5c-8a4a1e0b7c11"
	st, err := f.Stage(ctx, Attachments, name, strings.NewReader("first"), 10)
	if err != nil || st.Size() != 5 {
		t.Fatalf("Stage = %v", err)
	}
	if _, err := f.Size(Attachments, name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("staged file visible at its name: %v", err)
	}
	if err := st.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := st.Commit(); err == nil {
		t.Fatal("second Commit succeeded")
	}
	st.Discard() // after Commit: no-op
	if s, err := f.Size(Attachments, name); err != nil || s != 5 {
		t.Fatalf("after Commit: %d, %v", s, err)
	}

	other, err := f.Stage(ctx, Attachments, name, strings.NewReader("second!"), 10)
	if err != nil {
		t.Fatal(err)
	}
	other.Discard()
	if s, err := f.Size(Attachments, name); err != nil || s != 5 {
		t.Fatalf("Discard touched the name: %d, %v", s, err)
	}
	if ents, _ := os.ReadDir(filepath.Join(dir, "tmp")); len(ents) != 0 {
		t.Fatalf("staging files left: %d", len(ents))
	}

	// CommitIfAbsent never replaces a file.
	third, err := f.Stage(ctx, Attachments, name, strings.NewReader("third"), 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := third.CommitIfAbsent(); !errors.Is(err, ErrExists) {
		t.Fatalf("CommitIfAbsent over a file: %v", err)
	}
	third.Discard()
	fh, _, err := f.Open(Attachments, name)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(fh)
	fh.Close()
	if string(b) != "first" {
		t.Fatalf("content %q", b)
	}
	if err := f.Delete(Attachments, name); err != nil {
		t.Fatal(err)
	}
	fourth, err := f.Stage(ctx, Attachments, name, strings.NewReader("fourth"), 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := fourth.CommitIfAbsent(); err != nil {
		t.Fatalf("CommitIfAbsent on a free name: %v", err)
	}
	if s, err := f.Size(Attachments, name); err != nil || s != 6 {
		t.Fatalf("after CommitIfAbsent: %d, %v", s, err)
	}
	if ents, _ := os.ReadDir(filepath.Join(dir, "tmp")); len(ents) != 0 {
		t.Fatalf("staging files left: %d", len(ents))
	}
}

// The sweep removes staging files nobody changed for the grace period and
// never one this process is still writing or committing, whatever its age.
func TestSweepStaging(t *testing.T) {
	f, dir := newFiles(t)
	ctx := context.Background()
	old := time.Now().Add(-2 * StagingGrace)
	leftover := filepath.Join(dir, "tmp", stagingPrefix+"leftover")
	legacy := filepath.Join(dir, "tmp", "abcdef0123456789") // an older version's name
	fresh := filepath.Join(dir, "tmp", stagingPrefix+"fresh")
	for _, p := range []string{leftover, legacy, fresh} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{leftover, legacy} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	inUse, err := f.Stage(ctx, Sends, "abc", strings.NewReader("data"), 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dir, inUse.tmp), old, old); err != nil {
		t.Fatal(err)
	}
	n, err := f.SweepStaging(ctx, StagingGrace)
	if err != nil || n != 2 {
		t.Fatalf("SweepStaging = %d, %v; want 2", n, err)
	}
	for _, p := range []string{leftover, legacy} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s not swept", filepath.Base(p))
		}
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("fresh staging file swept")
	}
	if err := inUse.Commit(); err != nil {
		t.Fatalf("staging file in use was swept: %v", err)
	}
}
