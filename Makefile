# Most CI jobs run one of these targets, so `make <target>` reproduces them:
#   lint=fmt+vet, golangci-lint=lint, test, test-postgres=test (with
#   WARDEND_TEST_DATABASE_URL), fuzz, govulncheck=vuln, modules=tidy,
#   build, hadolint, actionlint, zizmor, chart.
# No target of the same name (they need Docker, a cluster or GitHub): image
# (`make docker` builds it, without the trivy scan), e2e, e2e-postgres
# (.claude/skills/bw-e2e/scripts/run.sh is the local form), chart-e2e
# (`make chart-e2e` needs docker and kind), dependency-review, CodeQL.
# `make check` is the Go and workflow part of the gate: fmt vet tidy lint test
# vuln. hadolint, actionlint, zizmor and chart need their tool on PATH and are
# not part of it.
SHELL := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

IMAGE    ?= ghcr.io/janwelker/wardend
VERSION  ?= dev
COMMIT   ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
# Seconds of the HEAD commit, for reproducible binaries and image layers.
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null)
DATE     := $(shell date -u -d "@$(SOURCE_DATE_EPOCH)" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LDFLAGS  := -s -w -buildid= -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
GOFLAGS_BUILD := -trimpath -buildvcs=false -mod=readonly
# `build` runs with GOWORK=off, as the Dockerfile does: the module alone
# decides the binary, never a go.work file next to it.

# Pinned here; Renovate bumps them through the comments.
# renovate: datasource=go depName=golang.org/x/vuln
GOVULNCHECK_VERSION ?= v1.11.0
# renovate: datasource=github-releases depName=golangci/golangci-lint
GOLANGCI_LINT_VERSION ?= v2.16.0
FUZZTIME ?= 20s
# -race needs cgo. CI (CI=true) always asks for it, so a runner without a C
# compiler fails there instead of silently dropping the detector; elsewhere it
# is used only when a compiler is found.
RACE ?= $(if $(CI),-race,$(if $(shell command -v cc 2>/dev/null),-race))

# The Helm chart and its tests. Tool versions are pinned in the CI workflow
# (HELM_VERSION and friends); locally any recent helm 3 or 4 works, plus the
# helm-unittest plugin, helm-docs and kubeconform on PATH.
CHART := charts/wardend
# The oldest Kubernetes the chart supports; kubeconform validates against it
# and the kind cluster of `make chart-e2e` runs it.
KUBERNETES_VERSION ?= 1.29.0
# CI pins this to a commit; `main` is for local runs.
CRDS_CATALOG_REF ?= main
CRDS_SCHEMA := https://raw.githubusercontent.com/datreeio/CRDs-catalog/$(CRDS_CATALOG_REF)/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json

.PHONY: help
help: ## List the targets
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-16s %s\n", $$1, $$2}'

.PHONY: build
build: ## Build ./bin/wardend (static, CGO-free)
	CGO_ENABLED=0 GOWORK=off go build $(GOFLAGS_BUILD) -ldflags "$(LDFLAGS)" -o bin/wardend ./cmd/wardend

.PHONY: fmt
fmt: ## Fail when a Go file is not gofmt-formatted
	@out="$$(gofmt -l -s .)"; \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

.PHONY: vet
vet: ## go vet
	go vet ./...

.PHONY: lint
lint: ## golangci-lint
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...

.PHONY: test
test: ## Unit tests with race detector (when a C compiler exists), shuffled, with coverage
	@[ -n "$(RACE)" ] || echo "no C compiler on PATH: running without -race (CI always uses it)"
	go test $(RACE) -shuffle=on -count=1 -timeout 30m -coverprofile=coverage.out -covermode=atomic ./...
	go tool cover -func=coverage.out | tail -n 1

# One target at a time costs its FUZZTIME plus start-up each; FUZZJOBS of them
# run side by side instead, each with FUZZPARALLEL fuzz workers (Go's default
# is one per CPU, which overlapping targets would oversubscribe). Every target
# keeps its FUZZTIME. A target's output is kept in a file under $TMPDIR and
# printed after the run, so lines of different targets never interleave; a
# failing one is printed without a fold. The crasher stays in
# testdata/fuzz/<Name>/ as before.
FUZZJOBS ?= 4
FUZZPARALLEL ?= 1
define FUZZ_ONE
pkg="$$1"; target="$$2"
log="$$FUZZ_DIR/$$(printf '%s %s' "$$pkg" "$$target" | tr -c 'A-Za-z0-9' _).log"
start="$$(date +%s)"
if go test -run='^$$' -fuzz="^$$target$$" -fuzztime="$$FUZZTIME" -parallel="$$FUZZPARALLEL" "$$pkg" >"$$log" 2>&1; then
  status=ok
else
  status=FAIL; touch "$$log.failed"
fi
printf '%-4s %s %s (%ss)\n' "$$status" "$$pkg" "$$target" "$$(( $$(date +%s) - start ))"
{ echo "== $$pkg $$target"; cat "$$log"; } >"$$log.out"
endef
export FUZZ_ONE

.PHONY: fuzz
fuzz: ## Run every Fuzz* target for FUZZTIME (default 20s) each, FUZZJOBS at a time
	@export FUZZ_DIR="$$(mktemp -d)" FUZZTIME="$(FUZZTIME)" FUZZPARALLEL="$(FUZZPARALLEL)"; \
	go test -list '^Fuzz' ./... | awk '/^Fuzz/ {n[c++]=$$1} /^ok[ \t]/ {for (i=0;i<c;i++) print $$2, n[i]; c=0}' >"$$FUZZ_DIR/targets"; \
	if [ ! -s "$$FUZZ_DIR/targets" ]; then echo "skip: no fuzz targets yet"; exit 0; fi; \
	echo "$$(wc -l <"$$FUZZ_DIR/targets") fuzz targets, $(FUZZJOBS) at a time, $(FUZZTIME) each"; \
	xargs -P "$(FUZZJOBS)" -n 2 bash -c "$$FUZZ_ONE" fuzz-one <"$$FUZZ_DIR/targets"; \
	failed=0; \
	for out in "$$FUZZ_DIR"/*.log.out; do \
	  log="$${out%.out}"; \
	  if [ -e "$$log.failed" ]; then failed=1; cat "$$out"; \
	  else \
	    title="$$(head -n1 "$$out")"; \
	    [ -z "$${GITHUB_ACTIONS:-}" ] || echo "::group::$${title#== }"; cat "$$out"; \
	    [ -z "$${GITHUB_ACTIONS:-}" ] || echo "::endgroup::"; \
	  fi; \
	done; \
	if [ "$$failed" = 1 ]; then echo "fuzz: at least one target failed (see above)" >&2; exit 1; fi

.PHONY: vuln
vuln: ## govulncheck
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

.PHONY: tidy
tidy: ## Verify modules and fail when go mod tidy changes anything
	go mod verify
	go mod tidy
	git diff --exit-code -- go.mod go.sum

.PHONY: licenses
licenses: ## Fail when a module compiled into the server has a licence that is not on the allow-list
	go run ./scripts/licenses

.PHONY: hadolint
hadolint: ## Lint the Dockerfile
	hadolint Dockerfile

.PHONY: actionlint
actionlint: ## Lint the workflows (needs actionlint, and shellcheck for run: steps, on PATH)
	actionlint

.PHONY: zizmor
zizmor: ## Static analysis of the workflows (needs zizmor on PATH; online audits need GH_TOKEN)
	zizmor .github/workflows

.PHONY: chart
chart: ## Lint, render, schema-check and unit-test the Helm chart
	@for f in $(CHART)/ci/*.yaml; do \
	  echo "== helm lint and kubeconform: $$f"; \
	  helm lint --strict $(CHART) -f "$$f"; \
	  helm template wardend $(CHART) -n wardend -f "$$f" \
	    | kubeconform -strict -summary -kubernetes-version $(KUBERNETES_VERSION) \
	        -schema-location default -schema-location '$(CRDS_SCHEMA)'; \
	done
	helm unittest $(CHART)
	@# The chart README is generated from values.yaml and must be committed.
	helm-docs --chart-search-root $(CHART) --template-files README.md.gotmpl --dry-run | diff -u $(CHART)/README.md - \
	  || { echo "chart README is out of date: run make chart-docs" >&2; exit 1; }

.PHONY: chart-scan
chart-scan: ## Fail when a chart rendering leaves the Pod Security Standards Restricted profile (needs helm, trivy, jq)
	@# The compliance spec holds only the Restricted controls, so the deliberate
	@# lack of a CPU limit (values.yaml) is not a finding. The checks embedded in
	@# the pinned trivy are used: no download, no drift. trivy's own --exit-code
	@# is 1 even when every control passes, so the verdict comes from the JSON
	@# summary.
	@dir="$$(mktemp -d)"; \
	helm template wardend $(CHART) -n wardend --set domain=https://vault.example.com > "$$dir/defaults.yaml" || exit 1; \
	for f in $(CHART)/ci/*.yaml; do \
	  helm template wardend $(CHART) -n wardend -f "$$f" > "$$dir/ci-$$(basename "$$f")" || exit 1; \
	done; \
	trivy config --quiet --skip-check-update --compliance k8s-pss-restricted-0.1 --report summary "$$dir"; \
	trivy config --quiet --skip-check-update --compliance k8s-pss-restricted-0.1 --report summary --format json "$$dir" \
	  | jq -e '(.SummaryControls | length) > 0 and all(.SummaryControls[]; .TotalFail == 0)' >/dev/null \
	  || { echo "a chart rendering leaves the Restricted Pod Security Standard (controls above)" >&2; exit 1; }

.PHONY: chart-docs
chart-docs: ## Regenerate the chart README from values.yaml
	helm-docs --chart-search-root $(CHART) --template-files README.md.gotmpl

.PHONY: chart-e2e
chart-e2e: ## Install the chart on a kind cluster with a locally built image, then helm test
	docker buildx build --load --build-arg VERSION=chart-e2e --build-arg COMMIT=$(COMMIT) -t wardend:chart-e2e .
	scripts/chart/e2e.sh wardend:chart-e2e

.PHONY: docker
docker: ## Build the image for the host platform and load it as IMAGE:dev
	docker buildx build --load \
	  --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) \
	  --build-arg SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) \
	  -t $(IMAGE):dev .

.PHONY: docker-multiarch
docker-multiarch: ## Build linux/amd64 and linux/arm64 without loading (smoke test)
	docker buildx build --platform linux/amd64,linux/arm64 \
	  --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) \
	  --build-arg SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) .

.PHONY: check
check: fmt vet tidy licenses lint test vuln ## The Go part of the PR gate, without Docker (not hadolint, actionlint, zizmor, chart)

.PHONY: clean
clean: ## Remove build output
	rm -f coverage.out bin/wardend
