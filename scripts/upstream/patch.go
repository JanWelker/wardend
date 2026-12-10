package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const maxPatchBytes = 5 << 20

// Finalize turns the agent's working tree changes into a patch. It must be run
// with a prebuilt binary, never with code from the (agent-modified) checkout.
// The work directory and everything under .upstream-work is excluded.
func Finalize(repo, outDir, workDirName string) (hasPatch bool, err error) {
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return false, err
	}
	g := gitRunner{dir: repo}
	excl := ":(exclude)" + workDirName
	if _, err := g.run("add", "--intent-to-add", "--all", "--", ".", excl); err != nil {
		return false, err
	}
	patch, trunc, err := g.runCapped(maxPatchBytes, "diff", "--binary", "--full-index", "--no-renames", "--no-ext-diff", "--no-textconv", "HEAD", "--", ".", excl)
	if err != nil {
		return false, err
	}
	if trunc {
		return false, fmt.Errorf("patch exceeds %d bytes", maxPatchBytes)
	}
	// Report violations early so the job fails before uploading anything.
	raw, err := g.run("diff", "--raw", "-z", "--no-renames", "--no-abbrev", "HEAD", "--", ".", excl)
	if err != nil {
		return false, err
	}
	changes, err := ParseRawZ(raw)
	if err != nil {
		return false, err
	}
	if res := CheckChanges(changes); len(res.Violations) > 0 {
		return false, fmt.Errorf("patch refused: %s", strings.Join(res.Violations, "; "))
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
		raw, err := g.run("diff", "--cached", "--raw", "-z", "--no-renames", "--no-abbrev")
		if err != nil {
			return nil, err
		}
		changes, err := ParseRawZ(raw)
		if err != nil {
			return nil, err
		}
		gr := CheckChanges(changes)
		if len(gr.Violations) > 0 {
			_, _ = g.run("reset", "--hard", "-q")
			_, _ = g.run("clean", "-fdq")
			return nil, fmt.Errorf("patch refused: %s", strings.Join(gr.Violations, "; "))
		}
		res.HasPatch, res.Paths, res.Dependencies = len(changes) > 0, gr.Paths, gr.Dependencies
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
