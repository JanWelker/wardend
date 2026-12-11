# Every CI job runs one of these targets, so `make <target>` reproduces it.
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
test: ## Unit tests with race detector, shuffled, with coverage
	go test -race -shuffle=on -count=1 -coverprofile=coverage.out -covermode=atomic ./...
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
check: fmt vet lint test vuln ## The PR gate without Docker

.PHONY: clean
clean: ## Remove build output
	rm -f coverage.out bin/wardend
