package main

import (
	"bytes"
	"fmt"
	"path"
	"sort"
	"strings"
	"unicode/utf8"
)

// Paths an AI-produced patch may never touch. Matching is case-insensitive and
// on the cleaned, slash-separated path.
var protectedPrefixes = []string{
	".github/",
	".upstream/",      // prompt, path filters and state are controlled by humans and the tool
	".upstream-work/", // work package scratch dir
	"scripts/upstream/",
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
	"cliff.toml",  // release notes and version bumps
	"security.md", // security contact and policy
}

// protectedNames are protected wherever they appear in the tree: build, lint,
// release, agent instructions and repository configuration that runs in CI
// or changes how git treats files.
var protectedNames = map[string]bool{
	"agents.md":      true,
	".agents":        true,
	"claude.md":      true,
	".claude":        true,
	"dockerfile":     true,
	"codeowners":     true,
	"renovate.json":  true,
	"renovate.json5": true,
	".renovaterc":    true,
	".gitattributes": true,
	".gitmodules":    true,
	"makefile":       true,
	"gnumakefile":    true,
	".dockerignore":  true,
	"go.work":        true,
	"go.work.sum":    true,
	".golangci.yml":  true,
	".golangci.yaml": true,
	".golangci.toml": true,
	".golangci.json": true,
	"cliff.toml":     true,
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
		if strings.HasPrefix(part, "dockerfile.") || strings.HasSuffix(part, ".dockerfile") {
			return true
		}
		if protectedNames[part] {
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

// CheckChanges applies the protected-path and file-mode policy. The only mode
// a patch may produce is a plain non-executable file (100644); 000000 stands
// for "absent" on the side of an add or delete. Executables (100755), symlinks
// (120000) and submodules (160000) are refused.
func CheckChanges(changes []RawChange) GuardResult {
	var r GuardResult
	for _, c := range changes {
		r.Paths = append(r.Paths, c.Path)
		if IsProtected(c.Path) {
			r.Violations = append(r.Violations, "protected path: "+c.Path)
		}
		for _, m := range []string{c.OldMode, c.NewMode} {
			if m != "000000" && m != "100644" {
				r.Violations = append(r.Violations, fmt.Sprintf("file mode %s is not allowed (only 100644): %s", m, c.Path))
				break
			}
		}
		if IsDependencyFile(c.Path) {
			r.Dependencies = true
		}
	}
	return r
}

// CheckPatchText refuses binary patches. git emits these for any content it
// considers binary (NUL bytes, for example ELF files); an AI port has no
// reason to produce one, and a reviewer cannot read it.
func CheckPatchText(patch []byte) []string {
	var v []string
	for _, line := range bytes.Split(patch, []byte("\n")) {
		if bytes.Equal(bytes.TrimRight(line, "\r"), []byte("GIT binary patch")) ||
			(bytes.HasPrefix(line, []byte("Binary files ")) && bytes.HasSuffix(bytes.TrimRight(line, "\r"), []byte(" differ"))) {
			v = append(v, "binary patch content is not allowed")
			break
		}
	}
	return v
}

// CheckContent refuses new file content that is not plain UTF-8 text: NUL
// bytes, an ELF header or invalid UTF-8 (the patch can be hand-made, so this
// is checked on the applied result, not only on git's binary detection).
func CheckContent(p string, b []byte) []string {
	switch {
	case bytes.HasPrefix(b, []byte("\x7fELF")):
		return []string{"executable (ELF) content: " + p}
	case bytes.IndexByte(b, 0) >= 0:
		return []string{"binary content (NUL byte): " + p}
	case !utf8.Valid(b):
		return []string{"content is not valid UTF-8: " + p}
	}
	return nil
}

// goModLockedVerbs are the go.mod directives a patch may not add, change or
// remove. Only require (and comments) may change; those changes are labelled
// dependencies-changed for review.
var goModLockedVerbs = map[string]bool{
	"module": true, "go": true, "toolchain": true, "godebug": true, "replace": true,
	"exclude": true, "retract": true, "tool": true, "ignore": true,
}

// goModDirectives returns the normalised non-require directives of a go.mod
// file, one entry per line ("verb args"), with block entries expanded. It is
// line based and deliberately strict: anything it does not understand is
// returned as an "unknown" entry so that a change to it is refused.
func goModDirectives(b []byte) []string {
	var out []string
	block := ""
	for _, raw := range strings.Split(string(b), "\n") {
		line := raw
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if block != "" {
			if f[0] == ")" {
				block = ""
				continue
			}
			if block != "require" {
				out = append(out, block+" "+strings.Join(f, " "))
			}
			continue
		}
		verb := f[0]
		if len(f) == 2 && f[1] == "(" {
			block = verb
			if !goModLockedVerbs[verb] && verb != "require" {
				out = append(out, "unknown "+verb+" (")
			}
			continue
		}
		if verb == "require" {
			continue
		}
		if !goModLockedVerbs[verb] {
			verb = "unknown " + verb
		}
		out = append(out, verb+" "+strings.Join(f[1:], " "))
	}
	sort.Strings(out)
	return out
}

// CheckGoMod compares the locked directives of the old and new go.mod. A new
// or deleted go.mod compares against an empty file, so it is always refused
// (its module line changes).
func CheckGoMod(p string, oldB, newB []byte) []string {
	o, n := goModDirectives(oldB), goModDirectives(newB)
	if strings.Join(o, "\n") == strings.Join(n, "\n") {
		return nil
	}
	seen := map[string]int{}
	for _, d := range o {
		seen[d]--
	}
	for _, d := range n {
		seen[d]++
	}
	var diff []string
	for d, c := range seen {
		switch {
		case c > 0:
			diff = append(diff, "+"+d)
		case c < 0:
			diff = append(diff, "-"+d)
		}
	}
	sort.Strings(diff)
	return []string{fmt.Sprintf("%s: only require directives may change (got %s)", p, strings.Join(diff, "; "))}
}

// guardStaged checks the staged changes of g (index against HEAD) and the
// patch text that produced them. It is the one guard used both where the
// patch is made and where it is applied.
func guardStaged(g gitRunner, patch []byte) (GuardResult, error) {
	raw, err := g.run("diff", "--cached", "--raw", "-z", "--no-renames", "--no-abbrev", "HEAD")
	if err != nil {
		return GuardResult{}, err
	}
	changes, err := ParseRawZ(raw)
	if err != nil {
		return GuardResult{}, err
	}
	gr := CheckChanges(changes)
	gr.Violations = append(gr.Violations, CheckPatchText(patch)...)
	for _, c := range changes {
		var newB []byte
		if c.NewMode != "000000" {
			s, err := g.run("cat-file", "blob", ":"+c.Path)
			if err != nil {
				return gr, err
			}
			newB = []byte(s)
			gr.Violations = append(gr.Violations, CheckContent(c.Path, newB)...)
		}
		if path.Base(c.Path) == "go.mod" {
			var oldB []byte
			if c.OldMode != "000000" {
				s, err := g.run("cat-file", "blob", "HEAD:"+c.Path)
				if err != nil {
					return gr, err
				}
				oldB = []byte(s)
			}
			gr.Violations = append(gr.Violations, CheckGoMod(c.Path, oldB, newB)...)
		}
	}
	return gr, nil
}
