package admin

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// The backup button keeps the newest keepBackups copies, counting the one
// it just wrote, and never touches other files.
func TestPruneBackups(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	write := func(name string, age int) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := base.Add(time.Duration(age) * time.Hour)
		if err := os.Chtimes(p, mt, mt); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 7 {
		write(fmt.Sprintf("wardend-old%d.sqlite3", i), i) // old6 is the newest
	}
	write("operator-copy.sqlite3", -100)
	write("wardend-notes.txt", -100)
	write("wardend-current.sqlite3", -200) // just written; its mtime must not matter

	if n := pruneBackups(dir, "wardend-current.sqlite3", 5); n != 3 {
		t.Fatalf("deleted %d, want 3", n)
	}
	entries, _ := os.ReadDir(dir)
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	want := []string{"operator-copy.sqlite3", "wardend-current.sqlite3", "wardend-notes.txt",
		"wardend-old3.sqlite3", "wardend-old4.sqlite3", "wardend-old5.sqlite3", "wardend-old6.sqlite3"}
	slices.Sort(left)
	if !slices.Equal(left, want) {
		t.Fatalf("left %v, want %v", left, want)
	}
	if n := pruneBackups(dir, "wardend-current.sqlite3", 5); n != 0 {
		t.Fatalf("second prune deleted %d", n)
	}
}
