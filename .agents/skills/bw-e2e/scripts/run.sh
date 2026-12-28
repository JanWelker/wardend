#!/usr/bin/env bash
# Drives a locally built wardend with the official Bitwarden CLI.
# Usage: .agents/skills/bw-e2e/scripts/run.sh   (from the repository root)
# Everything lives in a temp dir that is removed on exit; only processes
# started here are stopped.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
work="$(mktemp -d)"
port="${WARDEND_E2E_PORT:-18080}"
tls_port="${WARDEND_E2E_TLS_PORT:-18443}"
oidc_port="${WARDEND_E2E_OIDC_PORT:-18090}"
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
CGO_ENABLED=0 go build -o "$work/tlsproxy" ./.agents/skills/bw-e2e/scripts/tlsproxy

email="e2e@example.invalid"

step "start the fake OIDC provider on :$oidc_port, wardend on :$port and the TLS proxy on :$tls_port"
"$work/wardend-e2e" fake-oidc --listen "127.0.0.1:$oidc_port" --email "$email" >"$work/oidc.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 50); do
  if curl -fsS "http://127.0.0.1:$oidc_port/application/o/wardend/.well-known/openid-configuration" >/dev/null 2>&1; then break; fi
  sleep 0.2
done
mkdir -p "$work/data"
WARDEND_SSO_ENABLED=true \
WARDEND_SSO_AUTHORITY="http://127.0.0.1:$oidc_port/application/o/wardend/" \
WARDEND_SSO_CLIENT_ID=wardend \
WARDEND_SSO_CLIENT_SECRET=fake-client-secret-0123456789abcdef \
WARDEND_SSO_SCOPES="email profile offline_access" \
WARDEND_SSO_SIGNUPS_MATCH_EMAIL=true \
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
BW_PASSWORD="e2e-$(head -c 12 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')-Pw1!"
export BW_PASSWORD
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

step "bw login --sso (fake provider, links to the account by email)"
# bw opens the web vault hub URL with xdg-open and waits on a localhost
# listener for the code. The stand-in does what the vault page and a browser do.
mkdir -p "$work/fakebin"
cat >"$work/fakebin/xdg-open" <<EOF
#!/bin/sh
setsid "$work/wardend-e2e" sso-browser --cacert "$work/proxy.pem" "\$1" >>"$work/browser.log" 2>&1 &
EOF
chmod +x "$work/fakebin/xdg-open"
export BITWARDENCLI_APPDATA_DIR="$work/bw-sso"
bw config server "https://127.0.0.1:$tls_port" >/dev/null
if ! PATH="$work/fakebin:$PATH" BW_NOINTERACTION='' timeout 90 "$work/node_modules/.bin/bw" login --sso </dev/null >"$work/sso-login.log" 2>&1; then
  echo "bw login --sso failed:"; cat "$work/sso-login.log" "$work/browser.log" 2>/dev/null; tail -20 "$work/server.log"; exit 1
fi
BW_SESSION="$(bw unlock --passwordenv BW_PASSWORD --raw)"
export BW_SESSION
bw sync --force >/dev/null
[ "$(bw list items | jq length)" = 1 ]
[ "$(bw get password "$item_id")" = "s3cret-e2e" ]
bw logout >/dev/null

step "PASS"
