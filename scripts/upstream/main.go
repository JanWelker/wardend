// Command upstream is the tooling behind .github/workflows/upstream-sync.yml.
//
//	collect      clone the upstreams, filter new commits, write the work package
//	finalize     turn the agent's working tree changes into a patch
//	prepare-pr   guard + apply the patch, advance the state, write PR title/body
//
// Standard library only. It never talks to the GitHub API; git does all network I/O.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "collect":
		err = cmdCollect(os.Args[2:])
	case "finalize":
		err = cmdFinalize(os.Args[2:])
	case "prepare-pr":
		err = cmdPrepare(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "upstream:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: upstream collect|finalize|prepare-pr [flags]")
	os.Exit(2)
}

func setOutput(kv ...string) {
	p := os.Getenv("GITHUB_OUTPUT")
	if p == "" {
		return
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600) //nolint:gosec // G304: GITHUB_OUTPUT is set by the Actions runner
	if err != nil {
		return
	}
	defer f.Close()
	for i := 0; i+1 < len(kv); i += 2 {
		v := strings.NewReplacer("\n", " ", "\r", " ").Replace(kv[i+1]) // values come from the tool, but never allow multi-line
		fmt.Fprintf(f, "%s=%s\n", kv[i], v)
	}
}

func cmdCollect(args []string) error {
	fs := flag.NewFlagSet("collect", flag.ExitOnError)
	statePath := fs.String("state", ".upstream/state.json", "state file")
	pathsPath := fs.String("paths", ".upstream/paths.json", "path filter file")
	out := fs.String("out", "", "work package output directory (required)")
	work := fs.String("work", "", "directory for clones (default: <out>/../clones)")
	only := fs.String("only", "both", "both, or an upstream name")
	lim := DefaultLimits()
	fs.IntVar(&lim.MaxCommits, "max", lim.MaxCommits, "max relevant commits per upstream per run")
	fs.IntVar(&lim.MaxDiffPerCommit, "max-diff-bytes", lim.MaxDiffPerCommit, "diff size cap per commit")
	fs.IntVar(&lim.MaxTotal, "max-total-bytes", lim.MaxTotal, "size cap over all commit files")
	var overrides multiFlag
	fs.Var(&overrides, "override", "name=path-or-url; use another clone source (testing)")
	_ = fs.Parse(args)
	if *out == "" {
		return fmt.Errorf("-out is required")
	}
	if lim.MaxCommits < 1 || lim.MaxCommits > 200 {
		return fmt.Errorf("-max must be between 1 and 200")
	}
	st, err := LoadState(*statePath)
	if err != nil {
		return err
	}
	paths, err := LoadPaths(*pathsPath)
	if err != nil {
		return err
	}
	names := st.Names()
	if *only != "both" {
		if _, ok := st.Upstreams[*only]; !ok {
			return fmt.Errorf("unknown upstream %q (have %s)", *only, strings.Join(names, ", "))
		}
		names = []string{*only}
	}
	ov := map[string]string{}
	for _, o := range overrides {
		k, v, ok := strings.Cut(o, "=")
		if !ok {
			return fmt.Errorf("bad -override %q", o)
		}
		ov[k] = v
	}
	if *work == "" {
		*work = filepath.Join(filepath.Dir(filepath.Clean(*out)), "clones")
	}
	c := &Collector{Limits: lim, WorkDir: *work, OutDir: *out, Override: ov, Now: time.Now}
	idx, err := c.Collect(st, paths, names)
	if err != nil {
		return err
	}
	for ui := range idx.Upstreams {
		u := &idx.Upstreams[ui]
		fmt.Printf("%-12s mode=%-13s scanned=%d relevant=%d included=%d truncated=%v next=%s\n",
			u.Name, u.Mode, u.ScannedCount, u.RelevantTotal, len(u.Commits), u.Truncated, short(u.NextSHA))
	}
	setOutput("has_commits", fmt.Sprint(idx.HasCommits), "commit_count", fmt.Sprint(idx.CommitCount))
	return nil
}

func cmdFinalize(args []string) error {
	fs := flag.NewFlagSet("finalize", flag.ExitOnError)
	repo := fs.String("repo", ".", "checkout the agent worked in")
	out := fs.String("out", "", "output directory (required)")
	work := fs.String("work-dir-name", ".upstream-work", "work package dir inside the repo (excluded)")
	_ = fs.Parse(args)
	if *out == "" {
		return fmt.Errorf("-out is required")
	}
	has, err := Finalize(*repo, *out, *work)
	if err != nil {
		return err
	}
	if b, err := os.ReadFile(filepath.Join(*repo, *work, "summary.md")); err == nil {
		if len(b) > 200_000 {
			b = b[:200_000]
		}
		if err := os.WriteFile(filepath.Join(*out, "summary.md"), b, 0o600); err != nil { //nolint:gosec // G703: -out is an operator-supplied directory
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(*out, "finalize.txt"), []byte(fmt.Sprintf("has_patch=%v\n", has)), 0o600); err != nil {
		return err
	}
	fmt.Printf("has_patch=%v\n", has)
	setOutput("has_patch", fmt.Sprint(has))
	return nil
}

func cmdPrepare(args []string) error {
	fs := flag.NewFlagSet("prepare-pr", flag.ExitOnError)
	repo := fs.String("repo", ".", "clean checkout of the base branch")
	index := fs.String("index", "", "index.json from the collect job")
	patch := fs.String("patch", "", "changes.patch from the implement job (may not exist)")
	summary := fs.String("summary", "", "summary.md from the implement job (may not exist)")
	out := fs.String("out", "", "output directory for pr-body.md, commit-msg.txt")
	date := fs.String("date", time.Now().UTC().Format("20060102"), "date for the branch name, YYYYMMDD")
	fallback := fs.Bool("token-fallback", false, "PR opened with GITHUB_TOKEN: add the CI note")
	_ = fs.Parse(args)
	if *index == "" || *out == "" {
		return fmt.Errorf("-index and -out are required")
	}
	if len(*date) != 8 {
		return fmt.Errorf("-date must be YYYYMMDD")
	}
	res, err := Prepare(*repo, *index, *patch, *summary, *out, *date, *fallback)
	if err != nil {
		return err
	}
	fmt.Printf("branch=%s labels=%s has_patch=%v\n", res.Branch, strings.Join(res.Labels, ","), res.HasPatch)
	setOutput("branch", res.Branch, "title", res.Title, "labels", strings.Join(res.Labels, ","), "has_patch", fmt.Sprint(res.HasPatch))
	return nil
}
