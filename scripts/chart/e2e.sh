#!/usr/bin/env bash
# End-to-end test of the Helm chart on a kind cluster, run by `make chart-e2e`
# and by the chart-e2e job of ci.yml:
#
#   scripts/chart/e2e.sh <image>
#   E2E_VARIANT=cnpg scripts/chart/e2e.sh <image>
#
# <image> is a repo:tag in the local Docker daemon; it is loaded into the
# node and used with pullPolicy Never, so the test runs the image built in the
# same CI run, not a published one. KIND_NODE_IMAGE picks the node image
# (default: kind's own), KEEP=1 keeps the cluster, CLUSTER names it.
#
# The namespace enforces the `restricted` Pod Security Standard, so a pod spec
# that violates it is refused by the cluster, not by a template assertion.
#
# Install 1: default values plus open signups. Ready, `helm test`, the API,
#   the web vault, the WebSocket negotiate route and the absent admin panel
#   answer over a port-forward. Then the pod is replaced (Recreate) and must
#   come back on the same volume: an account registered before the restart
#   must still exist and its access token must still verify.
# Upgrade of install 1: an admin token from an existing Secret turns on the
#   admin panel, which proves the *_FILE wiring and the Secret mount.
# Key move of install 1: rsa_key.pem and code.key are copied from the volume
#   (read on the kind node) into a Secret and serverKeys is set, as the chart
#   README describes. The account's token must still verify, the log must say
#   the keys are unchanged; after the files are deleted from the volume the
#   next start must not create them again.
# Install 2: a path prefix in the domain, no persistence, a NetworkPolicy:
#   the probes and `helm test` must follow the prefix.
#
# E2E_VARIANT=cnpg (default: sqlite, the steps above) runs a different test on
# its own cluster: the CloudNativePG operator (pinned release manifest) is
# installed, then the chart with postgres.cnpg.enabled and small volumes. Ready,
# `helm test`, the API, the schema in PostgreSQL, a pod replacement (an account
# registered before it must survive), and
# `helm uninstall` must leave the Cluster in place (helm.sh/resource-policy: keep).
# CNPG_VERSION picks the operator release, CNPG_TIMEOUT the wait for the database.
# The operator supports only recent Kubernetes versions: use KIND_NODE_IMAGE
# for a node image it supports (see its supported releases page).
#
# Not tested here: Gateway or Ingress routing and the Cilium policy (no
# controller or CNI for them; kubeconform validates the objects),
# External Secrets.
set -euo pipefail

[ "$#" -eq 1 ] && [ -n "$1" ] || {
  echo "usage: scripts/chart/e2e.sh <image repo:tag>" >&2
  exit 2
}
IMAGE_REF="$1"
repo="${IMAGE_REF%:*}"
tag="${IMAGE_REF##*:}"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
chart="$root/charts/wardend"
CLUSTER="${CLUSTER:-wardend-e2e}"
VARIANT="${E2E_VARIANT:-sqlite}"
# Defaults for `make chart-e2e`; CI passes its own from ci.yml (keep them equal).
# renovate: datasource=github-releases depName=cloudnative-pg/cloudnative-pg extractVersion=^v(?<version>.+)$
CNPG_VERSION="${CNPG_VERSION:-1.30.3}"
# SHA-256 of the operator manifest of CNPG_VERSION; change both together.
CNPG_MANIFEST_SHA256="${CNPG_MANIFEST_SHA256:-31b9ff24a7e69de6d2742ffc7f3bfb0363da0a98f5f1495bc625a2ee48177251}"
CNPG_TIMEOUT="${CNPG_TIMEOUT:-8m}"
case "$VARIANT" in
  sqlite | cnpg) ;;
  *)
    echo "E2E_VARIANT must be sqlite or cnpg, got $VARIANT" >&2
    exit 2
    ;;
esac
NS=wardend-e2e
KEEP="${KEEP:-0}"
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
created=false
pf_pid=""

stop_pf() {
  if [ -n "$pf_pid" ]; then
    kill "$pf_pid" 2>/dev/null || true
    wait "$pf_pid" 2>/dev/null || true
    pf_pid=""
  fi
}

cleanup() {
  local rc=$?
  stop_pf
  if [ "$rc" -ne 0 ] && [ "$created" = true ]; then
    echo "::group::cluster state"
    kubectl -n "$NS" get all,pvc,secret,networkpolicy -o wide || true
    if [ "$VARIANT" = cnpg ]; then
      kubectl -n "$NS" get clusters.postgresql.cnpg.io -o yaml || true
      kubectl -n cnpg-system logs deployment/cnpg-controller-manager --tail=200 || true
    fi
    kubectl -n "$NS" describe pods || true
    for p in $(kubectl -n "$NS" get pods -o name 2>/dev/null); do
      echo "--- logs $p"
      kubectl -n "$NS" logs "$p" --all-containers --tail=200 || true
    done
    kubectl -n "$NS" get events --sort-by=.lastTimestamp | tail -n 60 || true
    echo "::endgroup::"
  fi
  if [ "$KEEP" = 1 ]; then
    echo "KEEP=1: cluster $CLUSTER and $work are kept; export KUBECONFIG=$KUBECONFIG"
  else
    [ "$created" = true ] && kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
    rm -rf "$work"
  fi
  exit "$rc"
}
trap cleanup EXIT

step() { printf -- '-- %s\n' "$*"; }
k() { kubectl -n "$NS" "$@"; }

# install <release> [helm args]: install and wait for the pod to be Ready.
install() {
  local rel="$1"
  shift
  step "helm upgrade --install $rel"
  helm upgrade --install "$rel" "$chart" -n "$NS" \
    --set "image.repository=$repo" --set "image.tag=$tag" --set image.pullPolicy=Never \
    --wait --timeout "${HELM_TIMEOUT:-3m}" "$@"
}

# http <release> <path> [curl args]: the status code of a request through a
# port-forward to the Service (a fresh forward per call keeps it simple).
http() {
  local rel="$1" path="$2" log="$work/pf.log" port="" i
  shift 2
  k port-forward "svc/$rel-wardend" :80 >"$log" 2>&1 &
  pf_pid=$!
  for ((i = 0; i < 30; i++)); do
    port="$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$log" | sed -n 1p)"
    [ -z "$port" ] || break
    sleep 1
  done
  [ -n "$port" ] || {
    cat "$log"
    return 1
  }
  curl -sS -o "$work/body" -w '%{http_code}' --max-time 20 "$@" "http://127.0.0.1:$port$path"
  stop_pf
}

# expect <release> <path> <status> [curl args]
expect() {
  local rel="$1" path="$2" want="$3" got
  shift 3
  got="$(http "$rel" "$path" "$@")"
  if [ "$got" != "$want" ]; then
    echo "$path: expected HTTP $want, got $got" >&2
    head -c 400 "$work/body" >&2 || true
    return 1
  fi
  step "$path -> $got"
}

# seed_account <release>: register an account over the open signup API and log
# in, leaving the access token in e2e_token. The token is signed with the key in
# the data directory and checked against the database, so `profile_ok` after a
# pod replacement proves that both came back from the same volume; a fresh,
# empty volume answers 401. The key and the ciphertexts are placeholders the
# server only checks for shape.
e2e_token=""
seed_account() {
  local rel="$1" enc pub
  pub='MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlhTgArXTIsEb21b3PxzwxVT6TuBcBIkFlxWHFTS0GUO1L46MlYAk08ey+hUCF3/P+yG5uatGFWQ1FOFpO3oVg0YVPthQ34RV9Gly6kr32TONi8DYnjIQsc79xm499lACYE83jNvUeimYA2xTiYzhmyFBpDa9WTd4PDUiNBdXAXhWim1ncImMDbtfR6yhVqDSC7lYVkH4+5oyntPfUa9nw3fXLdaMcUjieiGvFwriaFGOglzqvMZdanEFXpPCfZPIOxm4A26pnKwAItpnSpGJbk7rl/P5ZPsWhONY39pYi34HVYFR8e6R4rpaswJgwF8SKyFr1HAM/HKSK54sLfH0OQIDAQAB'
  enc='2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
  expect "$rel" /api/accounts/register 200 -X POST -H 'Content-Type: application/json' \
    -d "{\"email\":\"e2e@example.com\",\"masterPasswordHash\":\"e2e-hash\",\"key\":\"$enc\",\"kdf\":0,\"kdfIterations\":600000,\"keys\":{\"publicKey\":\"$pub\",\"encryptedPrivateKey\":\"$enc\"}}"
  expect "$rel" /identity/connect/token 200 -X POST \
    --data-urlencode grant_type=password --data-urlencode username=e2e@example.com \
    --data-urlencode password=e2e-hash --data-urlencode 'scope=api offline_access' \
    --data-urlencode client_id=web --data-urlencode deviceType=9 \
    --data-urlencode deviceIdentifier=00000000-0000-4000-8000-000000000001 --data-urlencode deviceName=e2e
  e2e_token="$(sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p' "$work/body")"
  [ -n "$e2e_token" ] || {
    echo "the login returned no access token" >&2
    return 1
  }
}

# profile_ok <release>: the account of seed_account is still there and its token still verifies.
profile_ok() {
  expect "$1" /api/accounts/profile 200 -H "Authorization: Bearer $e2e_token"
}

step "creating kind cluster $CLUSTER"
kind_args=(create cluster --name "$CLUSTER" --wait 120s)
[ -z "${KIND_NODE_IMAGE:-}" ] || kind_args+=(--image "$KIND_NODE_IMAGE")
kind "${kind_args[@]}"
created=true
kind load docker-image "$IMAGE_REF" --name "$CLUSTER"

kubectl create namespace "$NS"
kubectl label namespace "$NS" \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=latest

if [ "$VARIANT" = cnpg ]; then
  step "installing the CloudNativePG operator $CNPG_VERSION"
  manifest="$(mktemp)"
  curl -fsSL --retry 3 -o "$manifest" \
    "https://github.com/cloudnative-pg/cloudnative-pg/releases/download/v${CNPG_VERSION}/cnpg-${CNPG_VERSION}.yaml"
  echo "$CNPG_MANIFEST_SHA256  $manifest" | sha256sum -c --strict - ||
    { echo "the CloudNativePG $CNPG_VERSION manifest does not match CNPG_MANIFEST_SHA256" >&2; exit 1; }
  # Server-side: the CRDs are too large for the client-side annotation.
  kubectl apply --server-side -f "$manifest"
  rm -f "$manifest"
  kubectl wait --for=condition=Established --timeout=2m crd/clusters.postgresql.cnpg.io
  kubectl -n cnpg-system rollout status deployment/cnpg-controller-manager --timeout=3m

  # The pod starts before the operator has created the Secrets and the
  # database is up: it waits in ContainerCreating, then wardend retries.
  HELM_TIMEOUT="$CNPG_TIMEOUT" install one --set config.WARDEND_SIGNUPS_ALLOWED=true \
    --set postgres.cnpg.enabled=true --set postgres.cnpg.storage.size=1Gi \
    --set persistence.size=1Gi
  helm test one -n "$NS" --logs
  expect one /alive 200
  expect one /api/config 200
  expect one /notifications/hub/negotiate 401 -X POST
  test "$(k get clusters.postgresql.cnpg.io one-wardend-db -o jsonpath='{.status.phase}')" = "Cluster in healthy state"
  # wardend ran its migrations in PostgreSQL, not in a SQLite file.
  tables="$(k exec one-wardend-db-1 -c postgres -- psql -U postgres -d wardend -tAc \
    "select count(*) from information_schema.tables where table_schema = 'public'")"
  [ "${tables:-0}" -gt 0 ] || {
    echo "no tables in the wardend database" >&2
    exit 1
  }
  step "PostgreSQL has $tables tables"
  seed_account one
  profile_ok one

  step "replacing the pod: it must reconnect, find the account and reuse the data volume"
  k rollout restart deployment/one-wardend
  k rollout status deployment/one-wardend --timeout=3m
  helm test one -n "$NS"
  profile_ok one

  step "uninstalling: the Cluster must stay"
  helm uninstall one -n "$NS"
  k get clusters.postgresql.cnpg.io one-wardend-db
  k delete clusters.postgresql.cnpg.io one-wardend-db --wait=true --timeout=3m
  echo "chart e2e (cnpg): ok"
  exit 0
fi

# --- install 1
install one --set config.WARDEND_SIGNUPS_ALLOWED=true
helm test one -n "$NS" --logs
expect one /alive 200
expect one /api/config 200
# The WebSocket routes exist and want a token (404 would mean a missing route).
expect one /notifications/hub/negotiate 401 -X POST
expect one /admin/ 404
test "$(k get pvc one-wardend -o jsonpath='{.status.phase}')" = Bound
seed_account one
profile_ok one

step "replacing the pod: the volume with the database and the keys must be reused"
old_pod="$(k get pods -l app.kubernetes.io/instance=one,app.kubernetes.io/component=server -o name)"
k rollout restart deployment/one-wardend
k rollout status deployment/one-wardend --timeout=3m
new_pod="$(k get pods -l app.kubernetes.io/instance=one,app.kubernetes.io/component=server -o name)"
[ "$old_pod" != "$new_pod" ] || {
  echo "the pod was not replaced" >&2
  exit 1
}
helm test one -n "$NS"
# The account and its token survive: same database file, same signing key.
profile_ok one
# The restart left no pod behind that shares the database.
test "$(k get pods -l app.kubernetes.io/instance=one,app.kubernetes.io/component=server -o name | wc -l)" -eq 1

# --- upgrade with an admin token from an existing Secret
step "admin token from an existing Secret"
hash="$(printf '%s\n' 'chart-e2e-not-a-real-password' | docker run --rm -i "$IMAGE_REF" hash)"
# shellcheck disable=SC2016 # a literal prefix, not an expansion
[[ "$hash" == '$argon2id$'* ]] || {
  echo "wardend hash printed no PHC string" >&2
  exit 1
}
k create secret generic wardend-config --from-literal=admin-token="$hash"
install one --set config.WARDEND_SIGNUPS_ALLOWED=true \
  --set secrets.existingSecret=wardend-config --set secrets.keys.adminToken=admin-token
helm test one -n "$NS"
profile_ok one
# With a token the panel exists: it redirects to its login instead of answering 404.
expect one /admin/ 303

# --- move the keys of install 1 into a Secret
step "moving the signing and code keys into a Secret: nobody is signed out"
pv="$(k get pvc one-wardend -o jsonpath='{.spec.volumeName}')"
voldir="$(kubectl get pv "$pv" -o jsonpath='{.spec.hostPath.path}{.spec.local.path}')"
node="$CLUSTER-control-plane"
if [ -z "$voldir" ] || ! docker exec "$node" test -f "$voldir/rsa_key.pem"; then
  echo "no rsa_key.pem in the volume directory '$voldir' on $node" >&2
  exit 1
fi
docker exec "$node" cat "$voldir/rsa_key.pem" >"$work/rsa_key.pem"
docker exec "$node" cat "$voldir/code.key" >"$work/code.key"
k create secret generic wardend-keys --from-file="$work/rsa_key.pem" --from-file="$work/code.key"
rm -f "$work/rsa_key.pem" "$work/code.key"
install one --set config.WARDEND_SIGNUPS_ALLOWED=true \
  --set secrets.existingSecret=wardend-config --set secrets.keys.adminToken=admin-token \
  --set serverKeys.existingSecret=wardend-keys
helm test one -n "$NS"
profile_ok one
logs="$(k logs deployment/one-wardend)"
grep -q 'server keys unchanged since the last start' <<<"$logs" || {
  echo "the log does not say the keys are unchanged" >&2
  exit 1
}
grep -q 'still in the data directory' <<<"$logs" || {
  echo "no warning about the key files left on the volume" >&2
  exit 1
}
step "deleting the key files from the volume"
docker exec "$node" rm "$voldir/rsa_key.pem" "$voldir/code.key"
k rollout restart deployment/one-wardend
k rollout status deployment/one-wardend --timeout=3m
helm test one -n "$NS"
profile_ok one
logs="$(k logs deployment/one-wardend)"
if grep -q 'KEY_FILE' <<<"$logs"; then
  echo "key file warning after the files were deleted" >&2
  exit 1
fi
if docker exec "$node" test -e "$voldir/rsa_key.pem" || docker exec "$node" test -e "$voldir/code.key"; then
  echo "a key file was created on the volume again" >&2
  exit 1
fi

# --- install 2: path prefix, no persistence, plain NetworkPolicy
install two --set domain=https://vault.example.com/vault \
  --set persistence.enabled=false --set networkPolicy.type=kubernetes
helm test two -n "$NS"
expect two /vault/alive 200
expect two /alive 404

step "uninstalling"
helm uninstall one -n "$NS"
helm uninstall two -n "$NS"
echo "chart e2e: ok"
