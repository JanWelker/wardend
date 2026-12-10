package main

import (
	"fmt"
	"path"
	"strings"
)

// Paths an AI-produced patch may never touch. Matching is case-insensitive and
// on the cleaned, slash-separated path.
var protectedPrefixes = []string{
	".github/",
	".upstream/",      // prompt, path filters and state are controlled by humans and the tool
	".upstream-work/", // work package scratch dir
	"scripts/upstream/",
	".claude/",
	".goreleaser", // any release config file starting with this
	"docs/upstream-sync.md",
	"claude.md",
	"renovate.json",
	"renovate/",
	".renovaterc",
	"dockerfile",
	"license",
	".gitattributes",
	".gitmodules",
	".git/",
	"codeowners",
	"vendor/",
}

// IsProtected reports whether p must not be changed by an AI-produced patch.
func IsProtected(p string) bool {
	q := strings.ToLower(path.Clean(strings.ReplaceAll(p, "\\", "/")))
	q = strings.TrimPrefix(q, "./")
	if q == "." || strings.HasPrefix(q, "/") || q == ".." || strings.HasPrefix(q, "../") {
		return true
	}
	for _, part := range strings.Split(q, "/") {
		if part == ".git" || part == ".." {
			return true
		}
		// Dockerfile, Dockerfile.xyz or *.Dockerfile anywhere in the tree.
		if part == "dockerfile" || strings.HasPrefix(part, "dockerfile.") || strings.HasSuffix(part, ".dockerfile") {
			return true
		}
		if part == "codeowners" || part == "renovate.json" || part == "renovate.json5" || part == ".gitattributes" || part == ".gitmodules" {
			return true
		}
	}
	for _, pre := range protectedPrefixes {
		if q == strings.TrimSuffix(pre, "/") || strings.HasPrefix(q, pre) {
			return true
		}
	}
	return false
}

// IsDependencyFile reports files that make a patch carry the dependencies-changed label.
func IsDependencyFile(p string) bool {
	b := path.Base(p)
	return b == "go.mod" || b == "go.sum" || b == "go.work" || b == "go.work.sum"
}

// RawChange is one entry of `git diff --raw`.
type RawChange struct {
	OldMode, NewMode string
	Status           string
	Path             string
}

// ParseRawZ parses `git diff --raw -z --no-renames --no-abbrev` output.
func ParseRawZ(out string) ([]RawChange, error) {
	parts := strings.Split(out, "\x00")
	var res []RawChange
	for i := 0; i < len(parts); i++ {
		if parts[i] == "" {
			continue
		}
		meta := strings.Fields(strings.TrimPrefix(parts[i], ":"))
		if len(meta) != 5 || !strings.HasPrefix(parts[i], ":") {
			return nil, fmt.Errorf("unexpected raw diff entry %q", parts[i])
		}
		if i+1 >= len(parts) {
			return nil, fmt.Errorf("raw diff entry without path")
		}
		i++
		res = append(res, RawChange{OldMode: meta[0], NewMode: meta[1], Status: meta[4][:1], Path: parts[i]})
	}
	return res, nil
}

type GuardResult struct {
	Violations   []string
	Dependencies bool
	Paths        []string
}

// CheckChanges applies the protected-path and file-mode policy.
func CheckChanges(changes []RawChange) GuardResult {
	var r GuardResult
	for _, c := range changes {
		r.Paths = append(r.Paths, c.Path)
		if IsProtected(c.Path) {
			r.Violations = append(r.Violations, "protected path: "+c.Path)
		}
		for _, m := range []string{c.OldMode, c.NewMode} {
			if m == "120000" || m == "160000" {
				r.Violations = append(r.Violations, fmt.Sprintf("symlink or submodule (mode %s): %s", m, c.Path))
			}
		}
		if IsDependencyFile(c.Path) {
			r.Dependencies = true
		}
	}
	return r
}
