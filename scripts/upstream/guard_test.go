package main

import (
	"strings"
	"testing"
)

func TestIsProtectedBuildConfig(t *testing.T) {
	for _, p := range []string{
		"Makefile", "sub/GNUmakefile", "cliff.toml", ".golangci.yml", ".golangci.yaml", ".dockerignore",
		"go.work", "go.work.sum", "renovate.json", ".gitattributes", "internal/.gitattributes", ".gitmodules",
		"SECURITY.md", "security.md", ".github/CODEOWNERS",
	} {
		if !IsProtected(p) {
			t.Errorf("%s should be protected", p)
		}
	}
	for _, p := range []string{"README.md", "docs/api.md", "internal/makefile.go", "go.mod", "go.sum", ".gitignore"} {
		if IsProtected(p) {
			t.Errorf("%s should not be protected", p)
		}
	}
}

func TestCheckChangesModes(t *testing.T) {
	cases := map[string]RawChange{
		"new executable":  {OldMode: "000000", NewMode: "100755", Path: "internal/x"},
		"made executable": {OldMode: "100644", NewMode: "100755", Path: "internal/x"},
		"symlink":         {OldMode: "000000", NewMode: "120000", Path: "internal/x"},
		"submodule":       {OldMode: "000000", NewMode: "160000", Path: "internal/x"},
		"typechange":      {OldMode: "100644", NewMode: "120000", Path: "internal/x"},
	}
	for name, c := range cases {
		if r := CheckChanges([]RawChange{c}); len(r.Violations) != 1 {
			t.Errorf("%s: %+v", name, r)
		}
	}
	ok := []RawChange{
		{OldMode: "000000", NewMode: "100644", Path: "internal/a.go"},
		{OldMode: "100644", NewMode: "100644", Path: "internal/b.go"},
		{OldMode: "100644", NewMode: "000000", Path: "internal/c.go"},
	}
	if r := CheckChanges(ok); len(r.Violations) != 0 {
		t.Errorf("plain files refused: %v", r.Violations)
	}
}

func TestCheckPatchTextAndContent(t *testing.T) {
	if v := CheckPatchText([]byte("diff --git a/x b/x\nGIT binary patch\nliteral 5\n")); len(v) == 0 {
		t.Error("binary patch accepted")
	}
	if v := CheckPatchText([]byte("diff --git a/x b/x\nBinary files a/x and b/x differ\n")); len(v) == 0 {
		t.Error("binary marker accepted")
	}
	if v := CheckPatchText([]byte("diff --git a/x b/x\n+// GIT binary patch in a comment\n")); len(v) != 0 {
		t.Errorf("text mentioning binary refused: %v", v)
	}
	for name, b := range map[string][]byte{"elf": []byte("\x7fELFabc"), "nul": []byte("a\x00b"), "latin1": {0xe9, 'a'}} {
		if len(CheckContent(name, b)) == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	if len(CheckContent("ok", []byte("package x // ünïcode\n"))) != 0 {
		t.Error("utf-8 text refused")
	}
}

func TestCheckGoMod(t *testing.T) {
	base := "module github.com/JanWelker/wardend\n\ngo 1.27.5\n\nrequire (\n\tgolang.org/x/crypto v0.1.0\n)\n\nrequire example.com/ind v1.0.0 // indirect\n"
	allowed := []string{
		strings.Replace(base, "v0.1.0", "v0.2.0", 1),
		base + "\nrequire example.com/new v1.2.3\n",
		base + "// a comment\n",
		strings.Replace(base, "require example.com/ind v1.0.0 // indirect\n", "", 1),
	}
	for i, n := range allowed {
		if v := CheckGoMod("go.mod", []byte(base), []byte(n)); len(v) != 0 {
			t.Errorf("allowed change %d refused: %v", i, v)
		}
	}
	refused := map[string]string{
		"replace":         base + "\nreplace golang.org/x/crypto => ../evil\n",
		"replace block":   base + "\nreplace (\n\tgolang.org/x/crypto => example.com/fork v1.0.0\n)\n",
		"toolchain":       base + "\ntoolchain go1.99.0\n",
		"godebug":         base + "\ngodebug default=go1.20\n",
		"godebug block":   base + "\ngodebug (\n\tx509sha1=1\n)\n",
		"tool":            base + "\ntool example.com/evil/cmd\n",
		"go line":         strings.Replace(base, "go 1.27.5", "go 1.28", 1),
		"go line removed": strings.Replace(base, "go 1.27.5\n", "", 1),
		"module":          strings.Replace(base, "wardend", "evil", 1),
		"exclude":         base + "\nexclude golang.org/x/crypto v0.1.0\n",
		"unknown verb":    base + "\nfrobnicate x\n",
	}
	for name, n := range refused {
		if v := CheckGoMod("go.mod", []byte(base), []byte(n)); len(v) == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	if v := CheckGoMod("tools/go.mod", nil, []byte("module x\n")); len(v) == 0 {
		t.Error("new nested module accepted")
	}
}

// ---- sanitiser: links ----

func TestSanitizeBodyLinks(t *testing.T) {
	cases := []struct{ in, mustNot, must string }{
		{"see [docs](https://evil.example/x)", "](https://evil", "docs"},
		{"see [docs](https://evil.example/x \"title\")", "](https", "docs"},
		{"see [docs](/JanWelker/other)", "](/JanWelker", "docs"},
		{"bare https://evil.example/path here", "https://evil", "evil.example/path"},
		{"bare HTTP://EVIL.example", "HTTP://EVIL", "EVIL.example"},
		{"www.evil.example/x", "www.evil", "evil.example"},
		{"autolink <https://evil.example>", "https://evil", "evil.example"},
		{"mail mailto:a@b.example", "mailto:", "b.example"},
		{"[ref]: https://evil.example\n[click][ref]", "]: ", "click"},
		{"[`code`](https://evil.example)", "](https", "code"},
		{"`https://evil.example` in code", "`https://evil", "evil.example"},
		{"split [a\n](https://evil.example)", "](", "a"},
		{"nested [a [b](https://evil.example) c](https://evil.example)", "](https://evil", "b"},
		{"under_https://evil.example", "_https://evil", "evil.example"},
	}
	for _, c := range cases {
		out := SanitizeBody(c.in, 10_000)
		if strings.Contains(out, c.mustNot) {
			t.Errorf("%q -> %q still contains %q", c.in, out, c.mustNot)
		}
		if !strings.Contains(out, c.must) {
			t.Errorf("%q -> %q lost %q", c.in, out, c.must)
		}
	}
	keep := []string{
		"[fix](https://github.com/bitwarden/server/pull/1234)",
		"[c](https://github.com/dani-garcia/vaultwarden/commit/0123456789abcdef0123456789abcdef01234567)",
		"see https://github.com/bitwarden/server/commit/0123456789ab.",
	}
	for _, k := range keep {
		if out := SanitizeBody(k, 10_000); !strings.Contains(out, strings.TrimSuffix(strings.TrimPrefix(k, "see "), ".")) {
			t.Errorf("allowed link changed: %q -> %q", k, out)
		}
	}
	notAllowed := []string{
		"[x](https://github.com/bitwarden/server/issues/1)",
		"[x](https://github.com/evil/server/pull/1)",
		"[x](https://github.com/bitwarden/server/pull/1/../../../evil)",
		"[x](http://github.com/bitwarden/server/pull/1)",
		"[x](https://github.com.evil.example/bitwarden/server/pull/1)",
	}
	for _, n := range notAllowed {
		if out := SanitizeBody(n, 10_000); strings.Contains(out, "](") {
			t.Errorf("link kept: %q -> %q", n, out)
		}
	}
}
