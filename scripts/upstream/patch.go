package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const maxPatchBytes = 5 << 20

// MakePatch computes the patch of the agent's tree against the base commit.
//
// It never touches a repository the agent could have modified: baseRepo is a
// checkout made in a job the agent never ran in, it is cloned again into a
// temporary directory (so not even that checkout's .git/config is used), the
// tar is extracted into the fresh clone with ExtractTree, and git runs with
// system, global and attribute configuration disabled. Paths the packer
// skipped must not be tracked in the base commit.
func MakePatch(baseRepo, tarPath, reportPath, outDir string, lim TreeLimits) (hasPatch bool, err error) {
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return false, err
	}
	var rep PackReport
	if err := readJSON(reportPath, &rep); err != nil {
		return false, err
	}
	tmp, err := os.MkdirTemp("", "upstream-mkpatch-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(tmp)
	work := filepath.Join(tmp, "tree")
	src, err := filepath.Abs(baseRepo)
	if err != nil {
		return false, err
	}
	g := gitRunner{allowProtos: "file"}
	if _, err := g.run("clone", "--quiet", "--no-checkout", "--no-hardlinks", "--", src, work); err != nil {
		return false, err
	}
	g.dir = work
	// Attributes come from the base commit, not from a .gitattributes in the
	// agent's tree (git 2.40+; older git ignores it, and the guard refuses
	// .gitattributes changes either way). No repository config defines a
	// filter or diff driver: the clone's config is git's default.
	g.extraEnv = []string{"GIT_ATTR_SOURCE=HEAD"}
	// Index = HEAD without touching the (empty) work tree, so that `add -A`
	// stages exactly the differences, deletions included.
	if _, err := g.run("read-tree", "HEAD"); err != nil {
		return false, err
	}
	for _, s := range rep.Skipped {
		if g.ok("cat-file", "-e", "HEAD:"+s.Path) {
			return false, fmt.Errorf("tracked file %q was not packed (%s); refusing a patch that would delete it", s.Path, s.Reason)
		}
	}
	if _, err := ExtractTree(tarPath, work, lim); err != nil {
		return false, fmt.Errorf("extract: %w", err)
	}
	if _, err := g.run("add", "-A", "--", "."); err != nil {
		return false, err
	}
	patch, trunc, err := g.runCapped(maxPatchBytes, "diff", "--cached", "--binary", "--full-index", "--no-renames", "--no-ext-diff", "--no-textconv", "HEAD")
	if err != nil {
		return false, err
	}
	if trunc {
		return false, fmt.Errorf("patch exceeds %d bytes", maxPatchBytes)
	}
	// Report violations here already, so the run fails before an artifact
	// reaches the job with write access (which checks again).
	gr, err := guardStaged(g, []byte(patch))
	if err != nil {
		return false, err
	}
	if len(gr.Violations) > 0 {
		return false, fmt.Errorf("patch refused: %s", strings.Join(gr.Violations, "; "))
	}
	if patch == "" {
		return false, nil
	}
	return true, os.WriteFile(filepath.Join(outDir, "changes.patch"), []byte(patch), 0o600)
}

// ApplyResult is what prepare-pr reports to the workflow.
type ApplyResult struct {
	Branch       string
	Title        string
	Labels       []string
	Dependencies bool
	HasPatch     bool
	Paths        []string
}

// Prepare applies the patch to a clean checkout in repo, enforces the guard on
// the real resulting changes, advances the state file from the index and writes
// the PR title, body and commit message into outDir.
func Prepare(repo, indexPath, patchPath, summaryPath, outDir string, date string, tokenNote bool) (*ApplyResult, error) {
	var idx Index
	if err := readJSON(indexPath, &idx); err != nil {
		return nil, err
	}
	if err := idx.NextState.Validate(); err != nil {
		return nil, fmt.Errorf("index next_state: %w", err)
	}
	statePath := filepath.Join(repo, ".upstream", "state.json")
	cur, err := LoadState(statePath)
	if err != nil {
		return nil, err
	}
	for n, b := range idx.BaseState.Upstreams {
		if cur.Upstreams[n].LastSHA != b.LastSHA {
			return nil, fmt.Errorf("state for %s moved since collection (%s now, %s collected); rerun the workflow", n, short(cur.Upstreams[n].LastSHA), short(b.LastSHA))
		}
	}
	g := gitRunner{dir: repo}
	if out, err := g.run("status", "--porcelain"); err != nil || strings.TrimSpace(out) != "" {
		return nil, fmt.Errorf("checkout is not clean (err=%w)", err)
	}

	res := &ApplyResult{Labels: []string{"upstream-sync"}}
	if st, err := os.Stat(patchPath); err == nil && st.Size() > 0 {
		if st.Size() > maxPatchBytes {
			return nil, fmt.Errorf("patch exceeds %d bytes", maxPatchBytes)
		}
		abs, _ := filepath.Abs(patchPath)
		if _, err := g.run("apply", "--index", "--whitespace=nowarn", abs); err != nil {
			return nil, fmt.Errorf("patch does not apply: %w", err)
		}
		patchText, err := os.ReadFile(abs) //nolint:gosec // G304: operator-supplied path of a CLI flag
		if err != nil {
			return nil, err
		}
		gr, err := guardStaged(g, patchText)
		if err != nil {
			_, _ = g.run("reset", "--hard", "-q")
			_, _ = g.run("clean", "-fdq")
			return nil, err
		}
		if len(gr.Violations) > 0 {
			_, _ = g.run("reset", "--hard", "-q")
			_, _ = g.run("clean", "-fdq")
			return nil, fmt.Errorf("patch refused: %s", strings.Join(gr.Violations, "; "))
		}
		res.HasPatch, res.Paths, res.Dependencies = len(gr.Paths) > 0, gr.Paths, gr.Dependencies
	}
	if res.Dependencies {
		res.Labels = append(res.Labels, "dependencies-changed")
	}

	// The state is advanced here, from the trusted index, never by the agent.
	if err := SaveState(statePath, &idx.NextState); err != nil {
		return nil, err
	}
	if _, err := g.run("add", "--", ".upstream/state.json"); err != nil {
		return nil, err
	}

	res.Branch = fmt.Sprintf("upstream-sync/%s-%s", date, branchSuffix(&idx))
	res.Title = fmt.Sprintf("Upstream sync %s: %s", date, countsLine(&idx))

	summary := "_The agent wrote no summary; see the commit list below._"
	if b, err := os.ReadFile(summaryPath); err == nil && strings.TrimSpace(string(b)) != "" { //nolint:gosec // G304: operator-supplied path of a CLI flag
		summary = SanitizeBody(string(b), 40_000)
	}
	var body strings.Builder
	body.WriteString("Automated upstream sync. **Review carefully; nothing here is merged automatically.** The summary below was written by an AI agent from untrusted upstream text and sanitised (mentions, HTML and references neutralised).\n\n")
	if !res.HasPatch {
		body.WriteString("**No code changes.** This PR only advances `.upstream/state.json` so the analysed commits are not scanned again.\n\n")
	}
	if res.Dependencies {
		body.WriteString("**Dependencies changed** (`go.mod`/`go.sum`): review the new modules before merging.\n\n")
	}
	if tokenNote {
		body.WriteString("> CI was not triggered automatically because this PR was opened with `GITHUB_TOKEN`. Close and reopen it to run the checks (or configure `UPSTREAM_SYNC_TOKEN`, see docs/upstream-sync.md).\n\n")
	}
	body.WriteString("## Analysis\n\n" + summary + "\n\n## Upstream commits analysed\n" + CommitLinks(&idx) + "\n")
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(outDir, "pr-body.md"), []byte(body.String()), 0o600); err != nil {
		return nil, err
	}
	var cm strings.Builder
	cm.WriteString(res.Title + "\n\n")
	for ui := range idx.Upstreams {
		u := &idx.Upstreams[ui]
		if len(u.Commits) > 0 {
			fmt.Fprintf(&cm, "%s: %s..%s\n", u.Name, short(u.BaseSHA), short(u.NextSHA))
		}
	}
	if err := os.WriteFile(filepath.Join(outDir, "commit-msg.txt"), []byte(cm.String()), 0o600); err != nil {
		return nil, err
	}
	return res, nil
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func countsLine(idx *Index) string {
	var parts []string
	for ui := range idx.Upstreams {
		u := &idx.Upstreams[ui]
		if len(u.Commits) > 0 {
			parts = append(parts, fmt.Sprintf("%d from %s", len(u.Commits), u.Name))
		}
	}
	return strings.Join(parts, ", ")
}

// branchSuffix is the 7-char sha of the newest analysed upstream commit.
func branchSuffix(idx *Index) string {
	best, bestDate := "", ""
	for ui := range idx.Upstreams {
		u := &idx.Upstreams[ui]
		if len(u.Commits) == 0 {
			continue
		}
		last := u.Commits[len(u.Commits)-1]
		if best == "" || last.CommitDate > bestDate {
			best, bestDate = last.SHA, last.CommitDate
		}
	}
	if best == "" {
		return "none"
	}
	return best[:7]
}
