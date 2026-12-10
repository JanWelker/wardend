# Upstream sync

A scheduled pipeline that watches [bitwarden/server](https://github.com/bitwarden/server) and
[vaultwarden](https://github.com/dani-garcia/vaultwarden), has an AI agent decide which new commits
matter for wardend and port them in Go with tests, and opens a pull request. A human reviews and
merges. Nothing is ever merged automatically.

Files: `.github/workflows/upstream-sync.yml`, `scripts/upstream/` (Go, stdlib only, unit-tested),
`.upstream/state.json`, `.upstream/paths.json`, `.upstream/prompt.md`.

## How it works

```
schedule (daily 03:23 UTC) / workflow_dispatch
        |
  [collect]  contents: read, pull-requests: read, no AI
        |  - skip (green, notice) if an open PR from an `upstream-sync/*` branch exists
        |  - blobless shallow clone of each upstream, `last_sha..HEAD`, oldest first
        |  - keep commits that touch relevant paths (.upstream/paths.json), max 40 per upstream
        |  - work package: index.json + one text file per commit (message, files, capped diff)
        v  artifact `upstream-work`        (dry-run stops here)
  [implement]  contents: read ONLY, model key only, no other secret
        |  - Claude Code (anthropics/claude-code-action) reads CLAUDE.md + prompt + work package
        |  - classifies each commit port / already-covered / not-applicable / needs-human
        |  - edits Go code + tests; shell limited to go/gofmt in a network-less namespace + read-only git
        |  - a prebuilt tool turns the working tree into changes.patch; summary.md is the PR text
        v  artifact `upstream-result`      (patch + summary, nothing else)
  [open-pr]  contents: write, pull-requests: write, no AI
           - refuses the patch if it touches protected paths or creates symlinks/submodules
           - applies it on a new branch `upstream-sync/<YYYYMMDD>-<sha7>`, advances state.json
             from the collector's index (the agent never edits state), pushes
           - PR labels `upstream-sync` (+ `dependencies-changed` if go.mod/go.sum changed)
           - body = sanitised summary + links to every analysed upstream commit
```

State handling: `.upstream/state.json` holds `{repo, branch, last_sha, last_date}` per upstream and
only moves when a PR is opened (it is part of that PR, so merging the PR commits the progress).
If a run finds nothing relevant, no PR is opened and the state is not touched; the irrelevant range
is simply re-scanned next time (git path filtering is cheap, no AI runs) and skipped for good once
the next real PR advances the state past it. A PR with only classifications and no code (everything
was already-covered/not-applicable) is still opened, with only the state change, so a human sees
the decisions. If more than 40 relevant commits (or 400 KB of work package) are pending, the batch
stops at the last included commit and the backlog drains over the following runs, oldest first.
If `last_sha` is gone (force-push), the collector falls back to commits newer than `last_date` and
says so in the index and the PR.

Which commits are relevant is decided by globs in `.upstream/paths.json` (include `src/Api`,
`src/Identity`, `src/Core`, notifications/icons/events, entity models, Sqlite and Migrator
migrations for bitwarden/server; `src/**` and sqlite `migrations/**` for vaultwarden; tests,
`bitwarden_license`, billing/Stripe, SCIM, Secrets Manager, providers, `.csproj`/lock files and
mail templates excluded). Adjust through a normal PR; the file is protected from the agent.

## Setup (owner, once)

1. Repository secrets (Settings > Secrets and variables > Actions):
   - `ANTHROPIC_API_KEY`, or `CLAUDE_CODE_OAUTH_TOKEN` (the action accepts either). Use a key from a
     dedicated Anthropic workspace with a spend limit; it is the only credential the AI job sees.
   - `UPSTREAM_SYNC_TOKEN` (optional but recommended): fine-grained PAT or GitHub App installation
     token limited to this repository with `Contents: write` and `Pull requests: write`
     (no `Workflows`). Used only by the `open-pr` job. Without it the PR is opened with
     `GITHUB_TOKEN`, which does not trigger other workflows: the PR carries a note, and a
     maintainer must close and reopen it to run CI.
2. Settings > Actions > General > Workflow permissions: tick **Allow GitHub Actions to create and
   approve pull requests** (needed for the `GITHUB_TOKEN` fallback; harmless with a PAT).
3. Repository variables (optional): `UPSTREAM_SYNC_MODEL` (default `claude-opus-5-5`; current IDs:
   `claude-fable-5-2`, `claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5`),
   `UPSTREAM_SYNC_MAX_TURNS` (default `120`).
4. Labels `upstream-sync` and `dependencies-changed` are created on first use.
5. Protect the default branch (required review, required CI) and add `CODEOWNERS` entries for
   `.github/`, `.upstream/`, `scripts/upstream/` and `CLAUDE.md`.
6. Run once with `dry_run: true` (below), then once for real.

## Running it

- Manual: Actions > upstream-sync > Run workflow. Inputs: `upstream` (both/server/vaultwarden),
  `max_commits` (1-200), `dry_run`.
- Dry run: runs `collect` only and uploads the `upstream-work` artifact (index.json and
  `commits/*.txt`) so you can inspect exactly what the agent would see. No AI, no PR. It ignores
  the "open PR exists" skip.
- A manual run from a branch other than the default branch stops after `implement` (artifacts only).
- Locally: `go run ./scripts/upstream collect -out /tmp/pkg -work /tmp/clones -max 40`.
  `-override server=/path/to/clone` uses a local clone instead of GitHub.

## Reset or move the state

Edit `.upstream/state.json` in a normal PR: set `last_sha` to the upstream commit you want to start
after and `last_date` to its committer date (`git show -s --format=%cI <sha>`). To skip a backlog,
set both to the current upstream HEAD. To re-run a range, set an older pair. A stale open PR must be
merged or closed first (closing leaves its `upstream-sync/*` branch; delete it). If the state on
the default branch changed between collect and open-pr, open-pr aborts and the next run starts over.

## Security model and its limits

Upstream commit messages, file names and diffs are attacker-controllable text. Defences:

- The prompt declares the work package untrusted data and tells the agent to classify attempts to
  instruct it as `needs-human`. This is a mitigation, not a boundary.
- Job separation. The agent job has a read-only token and no secret except the model key. It cannot
  push, comment, or open PRs. Its output is a patch artifact, treated as hostile input by `open-pr`.
- Tools: file read/edit/write, `git status|diff|log`, and `go build|vet|test` / `gofmt` through
  `$RUNNER_TEMP/safe-go`, which runs inside `unshare --net` with module downloads disabled, so tests
  cannot reach the network. `WebFetch`, `WebSearch` and the action's GitHub tools are denied; any
  other Bash command is denied because nobody can approve it (`--permission-mode acceptEdits`).
  If the runner cannot create the namespace the job fails closed. Claude Code is also asked to scrub
  credentials from subprocess environments (`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`).
- Nothing from the checkout the agent modified is executed afterwards: the patching tool is built
  before the agent runs, and `open-pr` builds its own copy from a fresh default-branch checkout.
- Patch guard (`scripts/upstream/guard.go`, checked on the real result of `git apply`): refuses
  `.github/`, `.upstream/`, `scripts/upstream/`, `Dockerfile*`, release config, `renovate.json`,
  `CLAUDE.md`, `LICENSE`, `.claude/`, `CODEOWNERS`, any `.git` path, symlinks and submodules.
  `go.mod`/`go.sum` changes are allowed and labelled `dependencies-changed`.
- PR text is sanitised: capped, control/bidi/zero-width characters removed, HTML comments dropped,
  `<` and entities escaped, markdown images disabled, `@mentions` and `#123` references broken with
  a zero-width space so nobody is pinged and no upstream issue gets a backlink. Commit subjects are
  shown in code spans. Plain markdown links written by the agent are not removed.
- All actions are pinned to full commit SHAs; top-level `permissions: {}`; `persist-credentials:
  false`; timeouts on every job; untrusted values never reach `run:` scripts through `${{ }}`.
  Checked with `actionlint` and `zizmor`.

Residual risks: the agent's Go code is untrusted code until a human reads the PR, so review it as
you would a contribution from a stranger (the guard cannot judge logic or security rules). A
sufficiently clever injection can still make the agent write subtly wrong code or a misleading
summary. The model key is exposed to the agent process; keep its spend limit low. Anyone with
write access can dispatch the workflow.

## Cost control

Daily schedule, skipped while a sync PR is open (at most one in flight). Per run: at most 40 relevant
commits per upstream, 60 KB diff per commit, 400 KB work package, `--max-turns` (variable), 60 min
step and 75 min job timeouts, `max_commits` input for a smaller first run. Choose a cheaper model
with `UPSTREAM_SYNC_MODEL` (for example `claude-sonnet-5-5`). Irrelevant commits never reach the AI.
To pause the pipeline, disable the workflow in the Actions tab.

## Pinned action

`anthropics/claude-code-action` v1.0.296 (`d305b0f2...`), used in agent mode (`prompt` given, event
is `schedule`/`workflow_dispatch`). Inputs used: `anthropic_api_key`, `claude_code_oauth_token`,
`github_token`, `prompt`, `claude_args` (`--model`, `--max-turns`, `--permission-mode`,
`--allowedTools`, `--disallowedTools`). Update it by bumping the SHA and re-reading its
`docs/security.md` and `docs/usage.md`.
