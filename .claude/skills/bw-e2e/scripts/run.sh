#!/usr/bin/env bash
# Drives a locally built wardend with the official Bitwarden CLI.
# Usage: .claude/skills/bw-e2e/scripts/run.sh   (from the repository root)
# Everything lives in a temp dir that is removed on exit; only processes
# started here are stopped.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
work="$(mktemp -d)"
port="${WARDEND_E2E_PORT:-18080}"
tls_port="${WARDEND_E2E_TLS_PORT:-18443}"
pids=()
cleanup() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done
  if [ "${KEEP:-0}" = 1 ]; then echo "kept: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }

step "build"
CGO_ENABLED=0 go build -o "$work/wardend" ./cmd/wardend
CGO_ENABLED=0 go build -o "$work/wardend-e2e" ./cmd/wardend-e2e
CGO_ENABLED=0 go build -o "$work/tlsproxy" ./.claude/skills/bw-e2e/scripts/tlsproxy

step "start wardend on :$port and the TLS proxy on :$tls_port"
mkdir -p "$work/data"
WARDEND_DATA_DIR="$work/data" \
WARDEND_LISTEN_ADDR="127.0.0.1:$port" \
WARDEND_DOMAIN="https://127.0.0.1:$tls_port" \
WARDEND_SIGNUPS_ALLOWED=true \
WARDEND_WEB_VAULT_ENABLED=false \
  "$work/wardend" >"$work/server.log" 2>&1 &
pids+=($!)
"$work/tlsproxy" -listen "127.0.0.1:$tls_port" -backend "http://127.0.0.1:$port" \
  -cert-out "$work/proxy.pem" >"$work/proxy.log" 2>&1 &
pids+=($!)

for _ in $(seq 1 50); do
  if curl -fsS --cacert "$work/proxy.pem" "https://127.0.0.1:$tls_port/alive" >/dev/null 2>&1; then break; fi
  sleep 0.2
done
curl -fsS --cacert "$work/proxy.pem" "https://127.0.0.1:$tls_port/alive" >/dev/null ||
  { echo "server did not come up"; tail -20 "$work/server.log"; exit 1; }

step "register an account"
export BW_PASSWORD="e2e-$(head -c 12 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')-Pw1!"
email="e2e@example.invalid"
"$work/wardend-e2e" register --server "http://127.0.0.1:$port" --email "$email" --password-env BW_PASSWORD

step "install the pinned CLI"
cp .github/bw-cli/package.json .github/bw-cli/package-lock.json "$work/"
npm ci --ignore-scripts --prefix "$work" >/dev/null
bw() { "$work/node_modules/.bin/bw" "$@"; }
export BITWARDENCLI_APPDATA_DIR="$work/bw-appdata"
export NODE_EXTRA_CA_CERTS="$work/proxy.pem"
export BW_NOINTERACTION=true

step "bw flow"
bw config server "https://127.0.0.1:$tls_port" >/dev/null
bw login "$email" --passwordenv BW_PASSWORD >/dev/null
BW_SESSION="$(bw unlock --passwordenv BW_PASSWORD --raw)"
export BW_SESSION
bw sync --force >/dev/null

folder_id="$(bw get template folder | jq '.name="e2e"' | bw encode | bw create folder | jq -r .id)"
item_id="$(bw get template item | jq --arg f "$folder_id" \
  '.name="e2e login" | .folderId=$f | .login={"username":"alice","password":"s3cret-e2e","uris":[{"uri":"https://example.com"}]}' |
  bw encode | bw create item | jq -r .id)"
[ "$(bw list items | jq length)" = 1 ]
[ "$(bw get password "$item_id")" = "s3cret-e2e" ]

echo "attachment body" >"$work/att.txt"
bw create attachment --file "$work/att.txt" --itemid "$item_id" >/dev/null
att_id="$(bw get item "$item_id" | jq -r '.attachments[0].id')"
bw get attachment "$att_id" --itemid "$item_id" --output "$work/att.out" >/dev/null
cmp "$work/att.txt" "$work/att.out"

send_url="$(bw send -n "e2e send" "hello from e2e" | jq -r .accessUrl)"
# A recipient is a second, logged-out client; it must know the server too.
BITWARDENCLI_APPDATA_DIR="$work/bw-anon" BW_SESSION='' bw config server "https://127.0.0.1:$tls_port" >/dev/null
[ "$(BITWARDENCLI_APPDATA_DIR="$work/bw-anon" BW_SESSION='' bw send receive "$send_url")" = "hello from e2e" ]

bw lock >/dev/null
BW_SESSION="$(bw unlock --passwordenv BW_PASSWORD --raw)"
[ "$(bw get password "$item_id")" = "s3cret-e2e" ]
bw logout >/dev/null

step "PASS"
