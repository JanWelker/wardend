// Command licenses fails when a Go module compiled into the server has a
// licence that is not on the allow-list below. It reads the licence texts of
// the same set of modules the release collects into the image's /licenses
// (go list -deps ./cmd/wardend), so a dependency update that brings a
// copyleft or unrecognised licence is a failing check, not a surprise in a
// release. Usage: go run ./scripts/licenses (needs the module cache).
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// allowed lists the licences wardend's dependencies may use. All are
// permissive and compatible with AGPL-3.0. Adding one is a decision for the
// maintainer; the matchers below identify each by a phrase of its standard
// text.
var allowed = []struct {
	name  string
	match func(text string) bool
}{
	{"MIT", func(t string) bool { return strings.Contains(t, "permission is hereby granted, free of charge") }},
	{"Apache-2.0", func(t string) bool {
		return strings.Contains(t, "apache license") && strings.Contains(t, "version 2.0, january 2004")
	}},
	{"BSD-3-Clause", func(t string) bool {
		return bsdBase(t) && strings.Contains(t, "neither the name")
	}},
	{"BSD-2-Clause", func(t string) bool {
		return bsdBase(t) && !strings.Contains(t, "neither the name") && !strings.Contains(t, "endorse")
	}},
	{"ISC", func(t string) bool {
		return strings.Contains(t, "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee") ||
			strings.Contains(t, "permission to use, copy, modify, and distribute this software for any purpose with or without fee")
	}},
	// SQLite's own notice, shipped by modernc.org/sqlite as LICENSE-SQLITE.
	{"public domain", func(t string) bool { return strings.HasPrefix(t, "sqlite is public domain") }},
	{"MPL-2.0", func(t string) bool { return strings.Contains(t, "mozilla public license version 2.0") }},
}

func bsdBase(t string) bool {
	return strings.Contains(t, "redistribution and use in source and binary forms") &&
		strings.Contains(t, "redistributions of source code must retain") &&
		strings.Contains(t, "redistributions in binary form must reproduce")
}

// Classify returns the allowed licence the text is, or "".
func Classify(text string) string {
	t := strings.Join(strings.Fields(strings.ToLower(text)), " ")
	for _, l := range allowed {
		if l.match(t) {
			return l.name
		}
	}
	return ""
}

// notLicences are files named like a licence that are not one: the credit
// line of a logo, which is not part of any compiled code.
var notLicences = map[string]string{
	"modernc.org/memory": "license-logo",
}

// isLicenceFile reports whether a file name is a licence text (not a notice,
// patent grant or authors list, which the release copies but which state no
// licence).
func isLicenceFile(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "licen") || strings.HasPrefix(n, "copying")
}

// Check reports one problem per module whose licence files are missing or not
// all on the allow-list. dirs maps module path to its directory.
func Check(dirs map[string]string) []string {
	mods := make([]string, 0, len(dirs))
	for m := range dirs {
		mods = append(mods, m)
	}
	sort.Strings(mods)
	var problems []string
	for _, m := range mods {
		entries, err := os.ReadDir(dirs[m])
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", m, err))
			continue
		}
		found := 0
		for _, e := range entries {
			if e.IsDir() || !isLicenceFile(e.Name()) || strings.ToLower(e.Name()) == notLicences[m] {
				continue
			}
			found++
			b, err := os.ReadFile(filepath.Join(dirs[m], e.Name()))
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", m, err))
				continue
			}
			if Classify(string(b)) == "" {
				problems = append(problems, fmt.Sprintf("%s: %s is not an allowed licence (see scripts/licenses/main.go)", m, e.Name()))
			}
		}
		if found == 0 {
			problems = append(problems, m+": no licence file")
		}
	}
	return problems
}

func main() {
	out, err := exec.CommandContext(context.Background(), "go", "list", "-mod=readonly", "-deps",
		"-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}", "./cmd/wardend").Output()
	if err != nil {
		fmt.Fprintln(os.Stderr, "go list:", err)
		os.Exit(2)
	}
	dirs := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if path, dir, ok := strings.Cut(strings.TrimSpace(l), " "); ok {
			dirs[path] = dir
		}
	}
	if len(dirs) == 0 {
		fmt.Fprintln(os.Stderr, "no modules found")
		os.Exit(2)
	}
	if problems := Check(dirs); len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "licence check:", p)
		}
		os.Exit(1)
	}
	fmt.Printf("licence check: %d modules, all on the allow-list\n", len(dirs))
}
