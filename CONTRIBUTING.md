# Contributing to wardend

Thank you for helping. wardend is a Bitwarden-compatible server written in Go, maintained by one
person, and it stores password vaults, so changes are reviewed carefully and CI is strict. This
page tells you what you need for a first pull request. It stands on its own; `CLAUDE.md` in the
repository root holds the longer rules and recipes that the maintainer also uses with coding
assistants, and you can read it for detail (module-writing steps, the full list of security
rules), but you do not need it to start.

## Reporting a vulnerability

Do not open a public issue or pull request for a security problem. Use GitHub's private
vulnerability reporting, as described in [SECURITY.md](SECURITY.md). For what the server can and
cannot protect, and what counts as a vulnerability, see
[docs/security-model.md](docs/security-model.md).

For anything else, open an issue. For a change larger than a fix, an issue first saves work for
both of us.

## Build

You need Go, in the version of `go.mod` (1.27.5 at the time of writing). No C compiler is needed
to build: the binary is static and must stay that way (`CGO_ENABLED=0`).

```sh
go build ./...
make build                 # bin/wardend, static
go run ./cmd/wardend       # configuration from WARDEND_* variables, see docs/configuration.md
```

## Test

```sh
go test ./...                              # SQLite, no C compiler needed
go test -run TestName ./internal/api/vault/
go test -shuffle=on -count=1 ./...         # what CI adds: shuffled, no cache
```

`make test` and `make check` run the tests with the race detector (`-race`), which needs cgo and
a C compiler. CI runs them that way, and a test helper that shares state with a goroutine must
use an atomic or a lock. Without a C compiler, run the commands above and let CI run the race
detector.

**PostgreSQL.** The same suite runs against PostgreSQL 15 or newer when
`WARDEND_TEST_DATABASE_URL` is set. Every test creates and drops its own schema, so the user needs
to be allowed to do that in the database; CI also starts the server with a larger
`max_connections` (400) because tests run in parallel:

```sh
WARDEND_TEST_DATABASE_URL='postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable' go test ./...
```

CI runs the oldest and the newest supported PostgreSQL major. A query must work on SQLite and on
PostgreSQL with one text; see "Portable SQL" in `CLAUDE.md`.

**Other checks.**

```sh
make check                 # fmt, vet, lint, test (with -race), vuln: the PR gate without Docker
make lint                  # golangci-lint (downloaded by `go run`)
make fuzz                  # every Fuzz* target, 20 seconds each
make chart                 # Helm chart: lint, kubeconform, unit tests (needs helm, helm-unittest,
                           #   helm-docs and kubeconform)
make chart-scan            # trivy: every chart rendering stays within the Restricted Pod Security Standard (needs trivy, jq)
make chart-docs            # regenerate charts/wardend/README.md after editing values.yaml
```

`make chart-e2e` and the end-to-end job (the official command line client against a container)
need Docker; CI runs them for you.

## What a change needs

- **Tests.** Every handler gets a test through `internal/testutil` against a real database, and a
  test that user B cannot read or change user A's object (404 or 403). No mocks of the store. Use
  valid encrypted strings in tests (`testutil.EncSym`), not placeholders.
- **Security rules are not optional.** A change that breaks one is wrong even if the tests pass:
  the server never sees the master password; secrets are compared in constant time; tokens come
  from `crypto/rand` and are stored hashed; SQL is parameterised; request bodies are size limited;
  nothing sensitive goes into the log at `info` or above. The list is in `CLAUDE.md`.
- **Documentation in the same change.** A new `WARDEND_*` variable goes into
  `docs/configuration.md`. A deliberate difference from bitwarden/server or vaultwarden gets a row in
  `docs/differences.md`. A feature that moves in or out of "Not implemented" changes the README
  feature list. A new secret read from a `_FILE` variable also needs its entry in the chart.
- **Migrations.** New files only, never edit one that has been merged. Every migration exists
  twice, in `internal/db/migrations/` (SQLite) and `internal/db/migrations_pg/` (PostgreSQL), with
  the same number and name; tests fail when they drift.
- **Dependencies.** A new one needs a reason; the standard library is preferred.
- **Comments** explain why. Wrap errors with `%w` and context.

## Pull requests

1. Branch from `main`; never push to it. One concern per pull request.
2. Commit messages and the pull request title follow
   [Conventional Commits](https://www.conventionalcommits.org/): `feat`, `fix`, `docs`, `test`,
   `ci`, `chore`, `refactor`, `perf`, with an optional scope, for example
   `fix(vault): reject an empty folder name`. No emojis, and no attribution trailers.
3. Pull requests are squash merged, so the title becomes the commit on `main`.
4. Write what was wrong, what changed and how you checked it.
5. Update your branch from `main` before it merges: pull requests that are each green can break
   `main` together.

### Commits and releases

Every push to `main` can create a release, so the commit type matters. A release is cut when a
commit since the last tag changed a file that ends up in the image or binaries (`cmd/`,
`internal/`, other Go files the image build can see, the `Dockerfile`, `.dockerignore`, `go.mod`,
`go.sum`, `go.work`, `go.work.sum`, `vendor/`, `LICENSE`; test files, Markdown files and test
helper packages do not count). The next version comes from the commit types since the last tag:

| Commit | Effect below 1.0 |
| --- | --- |
| `!` after the type, or a `BREAKING CHANGE:` footer | next minor version (0.1.x to 0.2.0) |
| `feat` | next patch version |
| anything else (`fix`, `perf`, `refactor`, ...) | next patch version |

`docs`, `test`, `ci`, `chore`, and changes under `charts/` or `.github/` release nothing by
themselves; they go out with the next release that has a shipped change. A breaking change is
marked in the release notes, which is where operators look for it, so mark one when users must do
something.

A release run waits for the maintainer's approval on its `approve` job (the `release`
environment) after the build and the scan; one approval per run. When a newer run reaches that
job, an older run still waiting there is cancelled, so approve the newest one. After the approval,
`publish` first creates the version's git tag on the built commit and the draft release, and only
then signs, sets the image tags and publishes the release. If the tag is refused (main has moved
on) or the version is taken by another run, nothing is published: start a new run from the tip of
`main` (Run workflow, dry-run unticked). A version whose tag exists is reserved for good (tags
cannot be moved or deleted); the next run plans the version after it. The header of
`.github/workflows/release.yml` describes re-runs and recovery.

## CI and required checks

Every pull request runs about twenty jobs: lint (`gofmt`, `go vet`, `golangci-lint`), the tests on
SQLite and on two PostgreSQL versions, a short fuzz run, `govulncheck`, dependency review, builds
for amd64 and arm64, the container image build with a vulnerability scan, `hadolint`,
`actionlint`, `zizmor`, CodeQL, the Helm chart checks and install test, and the end-to-end jobs.
The repository's ruleset requires every one of them to pass, requires a pull request and allows
squash merges only. A job that is not in the ruleset blocks nothing, so a new job in
`.github/workflows/ci.yml` must be added to the required checks in the same change; that is
a repository setting the maintainer changes.

Every job reports on every pull request, but most do work only when the pull request changes a
file they read: each gated job checks its `PATHS_*` list in `ci.yml` with
`.github/actions/changed` and otherwise passes with "skipped by the path gate" in its log and
summary. A change to `ci.yml` or to that action runs everything, and so does every push to
`main`. A new job gets a path list that errs towards running (Makefile targets, embedded files,
files its tests open) or no gate at all.

`.github/`, the `Dockerfile`, `Makefile`,
`cliff.toml` and a few other files are listed in `.github/CODEOWNERS` for the maintainer.

## Where the code is

```text
cmd/wardend/        main: load config, run the server, `wardend hash`, `healthcheck`
internal/config/    WARDEND_* parsing and validation (fails closed)
internal/db/        SQLite and PostgreSQL, migrations per dialect
internal/store/     database access, one file per entity
internal/auth/      tokens, signing key
internal/crypto/    hashing, token and code helpers
internal/httpx/     router, request decoding, errors, middleware, rate limits
internal/api/<m>/   HTTP handlers per module (identity, accounts, vault, sends, orgs, twofactor,
                    emergency, admin, icons, web, sso)
internal/notify/    WebSocket hub; internal/mail/, internal/push/
internal/server/    wiring of everything
internal/testutil/  test server and a client doing real client-side crypto
charts/wardend/     Helm chart
docs/               user documentation
```

`CLAUDE.md` has the full table and the recipes for writing a module.

## Maintainer-only material

The scheduled workflow that proposes ports from bitwarden/server and vaultwarden, and how it is
set up, is described in [docs/upstream-sync.md](docs/upstream-sync.md). It matters to the
maintainer, not to an ordinary pull request.

## Licence

The project is AGPL-3.0 ([LICENSE](LICENSE)), and contributions come in under the same licence. Do not copy source text from vaultwarden or bitwarden/server verbatim:
port behaviour, not code.
