package storage

import (
	"strings"
	"testing"
)

func TestListDirs(t *testing.T) {
	files, _ := newFiles(t)
	id := "11111111-1111-4111-8111-111111111111"
	if _, err := files.Put(t.Context(), Attachments, id+"/a", strings.NewReader("x"), 10); err != nil {
		t.Fatal(err)
	}
	if _, err := files.Put(t.Context(), Attachments, "loose", strings.NewReader("x"), 10); err != nil {
		t.Fatal(err)
	}
	dirs, err := files.ListDirs(Attachments)
	if err != nil || len(dirs) != 1 || dirs[0].Name != id {
		t.Fatalf("dirs: %v %v", dirs, err)
	}
}
