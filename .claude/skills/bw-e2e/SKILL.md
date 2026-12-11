---
name: bw-e2e
description: Run a locally built wardend against the official Bitwarden CLI (bw) to prove real client compatibility. Use when the user says "test it with the real client", "run the e2e", "does bw still work", "check client compatibility", after changing the identity, accounts, vault, sends or attachment endpoints or any JSON shape a client reads, or when the CI e2e job fails and needs reproducing locally.
---

# bw-e2e

Unit and HTTP tests use this repository's own client helper, so they pass even when a
response shape drifts from what official clients expect. The official CLI is the check
that catches that. CI runs the same flow against the container image (`e2e` job in
`.github/workflows/ci.yml`); this skill runs it against a local build without Docker.

## Run

From the repository root, with Go, Node/npm, `jq` and `curl` on PATH:

```sh
.claude/skills/bw-e2e/scripts/run.sh
```

It builds `wardend`, `wardend-e2e` and a small TLS proxy, starts the server with a temp
data dir, registers an account, installs the CLI version pinned in `.github/bw-cli/`, and
runs: config, login, unlock, sync, create folder, create login item, list, get password,
attachment upload and download (compared byte for byte), text Send created and received
by a second logged-out client, lock, unlock, logout, then `bw login --sso` against a fake OIDC
provider (`wardend-e2e fake-oidc`; a fake `xdg-open` runs `wardend-e2e sso-browser`, which does
what the web vault hub page and a browser do), unlock, check the item, logout. It ends with `== PASS` or stops at
the first failing command. `KEEP=1` keeps the temp dir (server log in `server.log`).
Ports: `WARDEND_E2E_PORT` (18080), `WARDEND_E2E_TLS_PORT` (18443).

## Why it is built this way

- `bw` refuses plain http, even on localhost, so `scripts/tlsproxy` terminates TLS with a
  throwaway certificate and `NODE_EXTRA_CA_CERTS` makes the CLI trust it.
- `WARDEND_DOMAIN` **must** be the https proxy URL, not the plain listener: the server
  builds links and checks origins against it.
- The CLI cannot register accounts; `cmd/wardend-e2e register` does the client-side key
  derivation and talks to the plain listener directly.
- A Send recipient is a separate client state (`BITWARDENCLI_APPDATA_DIR`) that also needs
  `bw config server`, otherwise `bw send receive` refuses the URL.

## When it fails

A failure of the official client is a compatibility bug in the server, not in the script.
Find the request in `server.log` (`KEEP=1`), compare the response shape with what
bitwarden/server returns for that endpoint, fix the handler, and add an HTTP-level
regression test for the shape. Do not adapt the script to make it pass.

When the CLI version in `.github/bw-cli/package.json` changes, run this before merging:
new CLI releases are the usual source of new required fields.
