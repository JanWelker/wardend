package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const maxSummaryBytes = 200_000

// sandboxEnv is the complete environment inside the agent sandbox; the
// wrapper in upstream-sync.yml sets exactly these with bwrap --setenv.
var sandboxEnv = []string{
	"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL",
	"GOROOT", "GOPATH", "GOMODCACHE", "GOCACHE", "GOFLAGS", "GOPROXY", "GOSUMDB", "GONOSUMDB",
	"GOTOOLCHAIN", "GOTELEMETRY", "GOENV", "CGO_ENABLED",
	"GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_TERMINAL_PROMPT", "GIT_OPTIONAL_LOCKS",
}

func cmdProbe(args []string) error {
	fs := flag.NewFlagSet("sandbox-probe", flag.ExitOnError)
	var c ProbeConfig
	var ro, empty, writes multiFlag
	fs.StringVar(&c.Workspace, "workspace", "", "workspace directory (writable)")
	fs.StringVar(&c.Canary, "canary", "", "value only present in the host environment")
	fs.Var(&ro, "ro", "directory that must be read-only (repeatable)")
	fs.Var(&empty, "empty", "directory that must be empty (repeatable)")
	fs.Var(&writes, "host-write", "file to try to create; checked on the host afterwards (repeatable)")
	_ = fs.Parse(args)
	if c.Workspace == "" || c.Canary == "" {
		return fmt.Errorf("-workspace and -canary are required")
	}
	c.ReadOnly, c.EmptyDirs, c.HostWrites, c.AllowedEnv = ro, empty, writes, sandboxEnv
	if fail := SandboxProbe(c); len(fail) > 0 {
		return fmt.Errorf("sandbox self-test failed:\n  %s", strings.Join(fail, "\n  "))
	}
	fmt.Println("sandbox self-test passed")
	return nil
}

func cmdCheckHostWrites(args []string) error {
	if fail := CheckHostWrites(args); len(fail) > 0 {
		return fmt.Errorf("%s", strings.Join(fail, "; "))
	}
	return nil
}

func cmdPack(args []string) error {
	fs := flag.NewFlagSet("pack", flag.ExitOnError)
	src := fs.String("src", "", "the agent's working tree")
	exclude := fs.String("exclude", ".upstream-work", "directory inside -src to leave out (the work package)")
	out := fs.String("out", "", "new output directory for tree.tar, pack-report.json, summary.md")
	_ = fs.Parse(args)
	if *src == "" || *out == "" {
		return fmt.Errorf("-src and -out are required")
	}
	if err := os.Mkdir(*out, 0o750); err != nil {
		return err
	}
	rep, err := PackTree(*src, *exclude, filepath.Join(*out, "tree.tar"), DefaultTreeLimits())
	if err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(*out, "pack-report.json"), rep); err != nil {
		return err
	}
	if _, err := CopyRegular(filepath.Join(*src, *exclude, "summary.md"), filepath.Join(*out, "summary.md"), maxSummaryBytes); err != nil {
		return err
	}
	fmt.Printf("packed %d files, %d bytes; skipped %d\n", rep.Files, rep.Bytes, len(rep.Skipped))
	for _, s := range rep.Skipped {
		fmt.Printf("  skipped %q: %s\n", s.Path, s.Reason)
	}
	return nil
}

func cmdLeakscan(args []string) error {
	fs := flag.NewFlagSet("leakscan", flag.ExitOnError)
	var names multiFlag
	fs.Var(&names, "env", "name of an environment variable holding a secret (repeatable)")
	_ = fs.Parse(args)
	secrets := map[string]string{}
	for _, n := range names {
		secrets[n] = os.Getenv(n)
	}
	found, err := ScanLeaks(secrets, fs.Args())
	if err != nil {
		return err
	}
	if len(found) > 0 {
		var msg []string
		for _, f := range found {
			msg = append(msg, fmt.Sprintf("%s (%s) in %s", f.Secret, f.Form, f.File))
		}
		return fmt.Errorf("secret found in the agent's output, nothing is uploaded: %s", strings.Join(msg, "; "))
	}
	fmt.Println("leakscan: no secret found")
	return nil
}

func cmdMkpatch(args []string) error {
	fs := flag.NewFlagSet("mkpatch", flag.ExitOnError)
	repo := fs.String("repo", ".", "clean checkout of the base commit (never the agent's)")
	in := fs.String("in", "", "directory with tree.tar, pack-report.json and summary.md")
	out := fs.String("out", "", "output directory for changes.patch and summary.md")
	_ = fs.Parse(args)
	if *in == "" || *out == "" {
		return fmt.Errorf("-in and -out are required")
	}
	has, err := MakePatch(*repo, filepath.Join(*in, "tree.tar"), filepath.Join(*in, "pack-report.json"), *out, DefaultTreeLimits())
	if err != nil {
		return err
	}
	if _, err := CopyRegular(filepath.Join(*in, "summary.md"), filepath.Join(*out, "summary.md"), maxSummaryBytes); err != nil {
		return err
	}
	fmt.Printf("has_patch=%v\n", has)
	setOutput("has_patch", fmt.Sprint(has))
	return nil
}
