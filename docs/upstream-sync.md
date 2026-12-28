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
        |  - skip (green, notice) if an open upstream-sync PR exists (same repository,
        |    `upstream-sync/*` branch, `upstream-sync` label; forks are ignored)
        |  - blobless clone of each upstream with full commit history, `last_sha..HEAD`, oldest first
        |  - keep commits that touch relevant paths (.upstream/paths.json), max 40 per upstream
        |  - work package: index.json + one text file per commit (message, files, capped diff)
        v  artifact `upstream-work`        (dry-run stops here)
  [implement]  contents: read ONLY, model credential only
        |  - root-owned tool + sandbox wrapper installed, Go caches warmed, sandbox self-test
        |  - docker stopped, sudo removed (verified), post-agent actions made root-owned
        |  - Claude Code (anthropics/claude-code-action) gets the prompt + AGENTS.md and reads the work package,
        |    classifies each commit port / already-covered / not-applicable / needs-human,
        |    edits Go code + tests; its only shell is go/gofmt/read-only git in bubblewrap
        |  - pack: tar of the regular files of the tree (no .git), summary.md copied
        |  - leak scan of tar + summary for the model credential
        v  artifact `upstream-tree`        (tar + pack report + summary, nothing else)
  [patch]  contents: read, no secrets, fresh runner
        |  - builds the tool from its own checkout of the same commit
        |  - fresh clone, tar extracted into it, patch computed with hardened git, guard
        v  artifact `upstream-result`      (changes.patch + summary)
  [open-pr]  contents: write, pull-requests: write, no AI
           - applies the patch to the default branch and runs the guard again
           - new branch `upstream-sync/<YYYYMMDD>-<sha7>`, advances state.json from the
             collector's index (the agent never edits state), pushes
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
stops at the last included commit and the backlog drains over the following runs, oldest first
(with merges in the range, a commit may be analysed twice, never skipped).

The collector reads the complete commit history (never a shallow, date-cut clone: a branch with
old commit dates merged after `last_sha` would otherwise be skipped for good). If `last_sha` is not
in the upstream history or not an ancestor of the branch head (force-push, rewritten history), or
the clone is shallow, the run **fails closed** with `needs human: reset state` and nothing moves.
Reset the state as described below.

Which commits are relevant is decided by globs in `.upstream/paths.json` (include `src/Api`,
`src/Identity`, `src/Core`, notifications/icons/events, entity models, Sqlite and Migrator
migrations for bitwarden/server; `src/**` and sqlite `migrations/**` for vaultwarden; tests,
`bitwarden_license`, billing/Stripe, SCIM, Secrets Manager, providers, `.csproj`/lock files and
mail templates excluded). Adjust through a normal PR; the file is protected from the agent.

## Setup (owner, once)

1. Repository secrets (Settings > Secrets and variables > Actions):
   - `ANTHROPIC_API_KEY`, or `CLAUDE_CODE_OAUTH_TOKEN` (the action accepts either). Use an API key
     from a **dedicated Anthropic workspace with a low monthly spend limit**, used for nothing else.
     It is the only credential the agent job sees, and the agent process necessarily holds it, so
     plan for it leaking: a low limit bounds the damage, and rotating it is cheap.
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
5. Protect the default branch (required review, required CI) and turn on **Require review from
   Code Owners**: `.github/CODEOWNERS` assigns `.github/`, `.upstream/`, `scripts/upstream/`,
   `AGENTS.md`, `.agents/`, `CLAUDE.md`, `.claude/`, `Makefile`, `cliff.toml`, `Dockerfile`,
   `go.mod` and `renovate.json` to the owner.
6. The `release` environment (used by `release.yml`'s approve and recover jobs) must have a required reviewer
   and accept deployments from `main` only. A workflow file cannot set this; do it once:

   ```sh
   id=$(gh api users/JanWelker --jq .id)
   gh api -X PUT repos/JanWelker/wardend/environments/release --input - <<EOF
   {"reviewers":[{"type":"User","id":$id}],
    "deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}
   EOF
   gh api -X POST repos/JanWelker/wardend/environments/release/deployment-branch-policies \
     -f name=main -f type=branch
   # check
   gh api repos/JanWelker/wardend/environments/release \
     --jq '{reviewers: [.protection_rules[] | select(.type=="required_reviewers") | .reviewers[].reviewer.login], policy: .deployment_branch_policy}'
   gh api repos/JanWelker/wardend/environments/release/deployment-branch-policies --jq '.branch_policies[].name'
   ```
7. Run once with `dry_run: true` (below), then once for real.

## Running it

- Manual: Actions > upstream-sync > Run workflow. Inputs: `upstream` (both/server/vaultwarden),
  `max_commits` (1-200), `dry_run`.
- Dry run: runs `collect` only and uploads the `upstream-work` artifact (index.json and
  `commits/*.txt`) so you can inspect exactly what the agent would see. No AI, no PR. It ignores
  the "open PR exists" skip.
- A manual run from a branch other than the default branch stops after `patch` (artifacts only).
- Locally: `go run ./scripts/upstream collect -out /tmp/pkg -work /tmp/clones -max 40`.
  `-override server=/path/to/clone` uses a local clone instead of GitHub.

## Reset or move the state

Needed after a `needs human: reset state` failure (upstream force-push) or to skip or re-run a range.
Edit `.upstream/state.json` in a normal PR: set `last_sha` to the upstream commit you want to start
after and `last_date` to its committer date (`git show -s --format=%cI <sha>`). After a force-push,
find the last upstream commit you had analysed (its subject is in the last merged sync PR) in the
rewritten history, or pick the new upstream HEAD to skip ahead and check the gap by hand. To re-run
a range, set an older pair. A stale open PR must be merged or closed first (closing leaves its
`upstream-sync/*` branch; delete it). If the state on the default branch changed between collect
and open-pr, open-pr aborts and the next run starts over.

## Security model and its limits

Upstream commit messages, file names and diffs are attacker-controllable text, and so is
everything the agent produces from them: its code, its tests, and anything those tests do when
run. The design assumes the agent is fully hijacked by a prompt injection and limits what that
buys the attacker.

**The agent's commands run in a sandbox.** The agent's only shell is
`/usr/local/bin/wardend-sandbox` (root-owned, generated by the workflow), which runs `go`, `gofmt`
or `git status|diff|log|show` in bubblewrap: new user, PID, network, IPC, UTS and cgroup
namespaces, no capabilities, `no_new_privs`, nested user namespaces disabled, an empty
environment plus a fixed list of Go and git variables (also for bwrap's own PID 1, so
`/proc/1/environ` shows nothing), `/` read-only, tmpfs over `/tmp`, `/run`, `$HOME` and
`$RUNNER_TEMP`, the workspace writable but its `.git` read-only, the Go module cache read-only and
a build cache that only sandboxed builds use. Modules and build artefacts are prepared before the
agent runs (`go mod download`, `go build`, `go vet`, `go test -run '^$'`), so builds and tests work
without network. Bubblewrap rather than `docker run --network none`: docker needs its daemon,
whose socket is root on the runner and must be gone before the agent runs.

**A self-test proves the sandbox first.** Before the agent starts, the workflow runs a probe (the
`sandbox-probe` command of the pipeline tool) inside the sandbox: no TCP connection or DNS, only
a loopback interface, the workspace writable, `.git`, the module cache, GOROOT, `/usr/local/bin`
and `/etc` not, `$RUNNER_TEMP` empty, no docker socket, a private PID namespace with no runner or
agent process visible, a random canary placed in the caller's environment not visible in any
`/proc/*/environ`, no unexpected environment variable, `NoNewPrivs: 1`, and `go version` working.
Files it creates under `$RUNNER_TEMP`, `$HOME` and `/tmp` must not appear on the host. Then an
offline `go build ./...` must succeed. Any failure fails the job before the model is called.

**The runner is locked down before the agent runs.** Docker and containerd are stopped and masked
and their sockets removed (the runner user is in the `docker` group), `ptrace` is limited to
administrators, the code of the actions that run after the agent (`actions/*`) becomes
root-owned inside a root-owned sticky `_actions` directory, and the sudoers entries are removed;
the job fails if `sudo -n true` or `docker info` still works. The repository is fetched with plain
git instead of `actions/checkout` (whose post step runs git in the workspace after the agent), and
Bun is installed from a pinned, checksummed release instead of through the `oven-sh/setup-bun`
JavaScript action (which would live in a runner-writable directory and run a post step with the
job's Actions runtime token). The pipeline tool the later steps run is built and installed
root-owned before the agent starts, and those steps use an absolute shell path.

**The agent's own tools are confined.** Claude Code runs with `--permission-mode acceptEdits`:
file edits are accepted only inside the working directory, and anything that needs approval is
denied (there is nobody to approve). The only allowed shell commands are the sandbox wrapper
forms; plain `git` and `sudo` are explicitly denied. Deny rules (which beat allow rules) keep
Read/Glob/Grep/Edit/Write away from `/proc`, `/sys`, `/dev`, `$RUNNER_TEMP` (which holds
`GITHUB_ENV`, `GITHUB_PATH` and step scripts), the actions directory, dotfiles in `$HOME`, the
runner installation, the workspace `.git`, and (for edits) `.github/`, `.upstream/`,
`scripts/upstream/`, the root agent instructions and skill directories, `/opt`, `/usr`, `/etc`
and `/tmp`. `WebFetch`, `WebSearch` and the action's
GitHub tools are denied. The action itself restores `GITHUB_ENV`, `GITHUB_PATH` and git config
after the session.

**Nothing the agent touched is executed or trusted afterwards.** After the agent, the root-owned
tool packs the workspace into a tar of regular files only (no `.git`, no symlinks, devices,
FIFOs or sockets, read with `O_NOFOLLOW`; at most 2 MB per file, 64 MB and 20,000 files in all;
skipped files are listed in a report). A leak scan with the model credential in its environment
fails the job if the credential appears in the tar, the report or the summary, raw, hex (both
cases) or base64 (standard and URL alphabet, at every byte alignment), before anything is
uploaded. A separate `patch` job with no secrets, on a fresh runner, builds the tool from its
own checkout of the same commit, clones that checkout again, extracts the tar into the clone
(regular files only, clean relative UTF-8 names without control characters, no `..`, no `.git`
in any case, no overwrites, through `os.Root`, size and count capped), and computes the patch
with `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `core.attributesFile=/dev/null`,
`core.hooksPath=/dev/null`, `core.fsmonitor=false`, attributes read from the base commit
(`GIT_ATTR_SOURCE=HEAD`) and no external diff or textconv. A tracked file that the packer skipped
(replaced by a symlink, grown over the cap) fails the run instead of turning into a deletion.

**Patch guard** (`scripts/upstream/guard.go`; run in `patch` and again in `open-pr` on the result
of `git apply`): refuses `.github/`, `.upstream/`, `scripts/upstream/`, `Dockerfile*`, release
config (`.goreleaser*`, `cliff.toml`), `renovate.json*`, `Makefile`, `.golangci.*`,
`.dockerignore`, `go.work`, `go.work.sum`, `.gitattributes`, `.gitmodules`, agent files
(`AGENTS.md`, `.agents/`, `CLAUDE.md`, `.claude/` at any depth), `LICENSE`, `SECURITY.md`,
`CODEOWNERS`, `vendor/`, and any `.git` path; any file
mode other than `100644` (no executables, symlinks or submodules); binary patches and new content
with NUL bytes, an ELF header or invalid UTF-8; and in any `go.mod` every change except to
`require` lines (no `replace`, `toolchain`, `godebug`, `tool`, `exclude`, `retract`, `module` or
`go` line change, so no new nested modules either). `require` changes are labelled
`dependencies-changed`. `README.md` and other docs stay editable.

**PR text is sanitised:** capped, control/bidi/zero-width characters removed, HTML comments
dropped, `<` and entities escaped, markdown images disabled, `@mentions` and `#123` references
broken with a zero-width space, and every markdown link, reference definition and bare URL
(`http(s)://`, `ftp://`, `www.`, `mailto:`, `xmpp:`) made inert (the link syntax is broken and a
zero-width space follows the scheme) unless it points at
`https://github.com/bitwarden/server/` or `https://github.com/dani-garcia/vaultwarden/` `commit/<sha>`
or `pull/<n>`. Commit subjects are shown in code spans.

**Workflow hygiene:** all actions pinned to full commit SHAs, top-level `permissions: {}`,
`persist-credentials: false`, timeouts on every job, untrusted values never reach `run:` scripts
through `${{ }}`, no Actions caches in this workflow, and `release.yml` neither restores nor saves
any Actions cache (`cache: false` on `setup-go`, no `type=gha` image cache), so an entry written
by any run on `main` cannot reach a release. Checked with `actionlint` and `zizmor`.

### What is validated where

Locally (Go tests in `scripts/upstream`): the pack/extract/clean-clone patch path end to end
against a hostile tree (planted `.git/config` filter, textconv and fsmonitor, `.git/info/attributes`,
hooks, symlinks to `/proc`, a nested `.git`, a FIFO, oversized and executable files, an ELF file,
`.gitattributes`, `Makefile`, `go.mod` `replace`), tar entries with `..`, absolute paths, `.git`,
symlinks, hard links, devices and duplicates, the leak scan in every encoding, the guard, the
sanitiser, the collector's history checks, and the parts of the sandbox probe that are meaningful
outside a sandbox. The wrapper script is checked with shellcheck.

Only on a live runner (this repository cannot run bubblewrap or systemd locally): the bubblewrap
mounts and namespaces, the AppArmor sysctl, the apt pin, stopping docker, removing sudo, the
ownership change of `_actions`, and Claude Code's interpretation of the deny rules. Each of these
fails closed: a missing package version, a failing sysctl, a sandbox property that does not hold,
a reachable docker or a working sudo stops the job before the model is called. If the runner image
changes the location of `_actions`, the lock-down step fails rather than continuing.

### Residual risks

- The agent's Go code is untrusted code until a human reads the PR; review it as you would a
  contribution from a stranger. The guard cannot judge logic or security rules, and a clever
  injection can still produce subtly wrong code or a misleading summary.
- The model credential is in the agent process's memory and environment. The deny rules keep the
  agent's file tools away from `/proc`, and the sandbox cannot see the agent process, but the deny
  rules are enforced by Claude Code itself; if it ever followed a symlink created by sandboxed code
  without checking the target, the agent could read its own environment. The leak scan then
  catches the plain, hex and base64 forms, not an encoding the attacker invents (XOR, splitting).
  The model conversation itself goes to Anthropic. Hence the dedicated, low-limit key.
- The same applies to writes: the file tools are confined to the workspace by permission rules,
  not by the kernel. The post-agent steps are protected independently (root-owned tool and
  actions, absolute shell, restored `GITHUB_ENV`/`GITHUB_PATH`), but the remaining composite steps
  of `claude-code-action` itself run from its runner-writable directory with the model credential.
- The sandbox shares the kernel with the runner; a kernel exploit from inside bubblewrap escapes it.
- After the lock-down the runner's own cleanup may warn about root-owned directories in
  `_actions`; hosted runners are discarded after the job.
- Anyone with write access can dispatch the workflow.

## Cost control

Daily schedule, skipped while a sync PR is open (at most one in flight). Per run: at most 40 relevant
commits per upstream, 60 KB diff per commit, 400 KB work package, `--max-turns` (variable), 60 min
step and 90 min job timeouts, `max_commits` input for a smaller first run. Choose a cheaper model
with `UPSTREAM_SYNC_MODEL` (for example `claude-sonnet-5-5`). Irrelevant commits never reach the AI,
and the sandbox self-test runs before the model is called. To pause the pipeline, disable the
workflow in the Actions tab.

## Pinned versions

- `anthropics/claude-code-action` v1.0.296 (`d305b0f2...`), used in agent mode (`prompt` given,
  event is `schedule`/`workflow_dispatch`). Inputs used: `anthropic_api_key`,
  `claude_code_oauth_token`, `github_token`, `path_to_bun_executable`, `prompt`, `claude_args`
  (`--model`, `--max-turns`, `--permission-mode`, `--allowedTools`, `--disallowedTools`). Update it
  by bumping the SHA and re-reading its `action.yml`, `docs/security.md` and `docs/usage.md` at
  that SHA (`gh api 'repos/anthropics/claude-code-action/contents/docs/security.md?ref=<sha>'`);
  check that it still honours `path_to_bun_executable`, does not add nested JavaScript actions,
  and set `BUN_VERSION`/`BUN_SHA256` to the Bun version its `action.yml` pins
  (`gh api repos/oven-sh/bun/releases/tags/bun-v<version> --jq '.assets[] | select(.name=="bun-linux-x64.zip") | .digest'`).
- `bubblewrap` from the Ubuntu 24.04 archive, `BWRAP_APT_VERSION` in the workflow. Ubuntu removes
  superseded versions from the index, so after a security update the install step fails (closed)
  until the pin is bumped to the new version (`apt-cache policy bubblewrap` on a runner, or the
  Launchpad page for the noble source package).
