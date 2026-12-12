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
	CGO_ENABLED=0 go build $(GOFLAGS_BUILD) -ldflags "$(LDFLAGS)" -o bin/wardend ./cmd/wardend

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

.PHONY: fuzz
fuzz: ## Run every Fuzz* target for FUZZTIME (default 20s) each
	@found=0; \
	for pkg in $$(go list ./...); do \
	  for target in $$(go test -list '^Fuzz' "$$pkg" | grep '^Fuzz' || true); do \
	    found=1; echo "== fuzz $$pkg $$target ($(FUZZTIME))"; \
	    go test -run='^$$' -fuzz="^$$target$$" -fuzztime=$(FUZZTIME) "$$pkg"; \
	  done; \
	done; \
	if [ "$$found" = 0 ]; then echo "skip: no fuzz targets yet"; fi

.PHONY: vuln
vuln: ## govulncheck
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

.PHONY: tidy
tidy: ## Verify modules and fail when go mod tidy changes anything
	go mod verify
	go mod tidy
	git diff --exit-code -- go.mod go.sum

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
check: fmt vet tidy lint test vuln ## The Go part of the PR gate, without Docker (not hadolint, actionlint, zizmor, chart)

.PHONY: clean
clean: ## Remove build output
	rm -f coverage.out bin/wardend
