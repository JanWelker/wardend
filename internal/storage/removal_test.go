package storage

import (
	"errors"
	"strings"
	"testing"
)

func TestRemovalMarkers(t *testing.T) {
	files, _ := newFiles(t)
	id := "11111111-1111-4111-8111-111111111111"
	if l, err := files.ListRemovals(Attachments); err != nil || len(l) != 0 {
		t.Fatalf("markers before any: %v %v", l, err)
	}
	if ok, err := files.HasDir(Attachments, id); err != nil || ok {
		t.Fatalf("HasDir of a missing dir: %v %v", ok, err)
	}
	if _, err := files.Put(t.Context(), Attachments, id+"/a", strings.NewReader("x"), 10); err != nil {
		t.Fatal(err)
	}
	if ok, err := files.HasDir(Attachments, id); err != nil || !ok {
		t.Fatalf("HasDir: %v %v", ok, err)
	}
	if err := files.MarkRemoval(Attachments, id); err != nil {
		t.Fatal(err)
	}
	if err := files.MarkRemoval(Attachments, id); err != nil {
		t.Fatalf("marking twice: %v", err)
	}
	l, err := files.ListRemovals(Attachments)
	if err != nil || len(l) != 1 || l[0].Name != id {
		t.Fatalf("markers: %v %v", l, err)
	}
	if l, _ := files.ListRemovals(Sends); len(l) != 0 {
		t.Fatalf("marker listed in the wrong area: %v", l)
	}
	if err := files.UnmarkRemoval(Attachments, id); err != nil {
		t.Fatal(err)
	}
	if err := files.UnmarkRemoval(Attachments, id); err != nil {
		t.Fatalf("unmarking a missing marker: %v", err)
	}
	if l, _ := files.ListRemovals(Attachments); len(l) != 0 {
		t.Fatalf("marker left: %v", l)
	}
	for _, bad := range []struct {
		area Area
		dir  string
	}{{IconCache, id}, {Attachments, id + "/a"}, {Attachments, ".."}, {Sends, ""}} {
		if err := files.MarkRemoval(bad.area, bad.dir); !errors.Is(err, ErrInvalidName) {
			t.Errorf("MarkRemoval(%q, %q) = %v, want ErrInvalidName", bad.area, bad.dir, err)
		}
	}
}
