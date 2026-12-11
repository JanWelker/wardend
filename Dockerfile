# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e

# wardend: static Go binary plus the web vault in a FROM scratch image.
# The Go build runs on the build host's own architecture and cross-compiles,
# so a multi-platform build needs no QEMU.
#
#   docker buildx build --build-arg VERSION=1.2.3 -t wardend .
#
# The release workflow passes VERSION, COMMIT and SOURCE_DATE_EPOCH; the
# defaults are for local builds.

# ---------------------------------------------------------------- web vault
# Pre-built web vault of dani-garcia/bw_web_builds. Renovate bumps the version
# and the checksum together (see renovate.json); the build fails when the
# tarball does not match the checksum.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS webvault
# renovate: datasource=github-release-attachments depName=dani-garcia/bw_web_builds
ARG WEB_VAULT_VERSION=v2026.10.1
ARG WEB_VAULT_SHA256=354de9056c871e48db84975985e7d57c111ac6537bd4e4720488019e8638060f
ADD --checksum=sha256:${WEB_VAULT_SHA256} \
    https://github.com/dani-garcia/bw_web_builds/releases/download/${WEB_VAULT_VERSION}/bw_web_${WEB_VAULT_VERSION}.tar.gz \
    /tmp/web-vault.tar.gz
# The tarball holds a single top-level web-vault/ directory.
RUN mkdir /out \
 && tar -xzf /tmp/web-vault.tar.gz -C /out \
 && test -f /out/web-vault/index.html

# -------------------------------------------------------------------- build
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build
# Fail instead of downloading a different toolchain than the pinned image.
ENV GOTOOLCHAIN=local \
    CGO_ENABLED=0
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
# Seconds since the epoch of the commit; empty for local builds.
ARG SOURCE_DATE_EPOCH=

WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    date=unknown; \
    if [ -n "${SOURCE_DATE_EPOCH}" ]; then \
      date="$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ)"; \
    fi; \
    GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -trimpath -buildvcs=false -mod=readonly \
      -ldflags "-s -w -buildid= -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${date}" \
      -o /out/wardend ./cmd/wardend

# Files the scratch image needs but cannot create itself: the unprivileged
# user and a sticky /tmp (/rootfs), an empty data directory (/owned, chowned
# by the COPY below).
RUN set -eu; \
    mkdir -p /rootfs/etc /rootfs/tmp /owned/data; \
    printf 'root:x:0:0:root:/:/sbin/nologin\nwardend:x:65532:65532:wardend:/data:/sbin/nologin\n' > /rootfs/etc/passwd; \
    printf 'root:x:0:\nwardend:x:65532:\n' > /rootfs/etc/group; \
    chmod 0700 /owned/data; \
    chmod 1777 /rootfs/tmp

# ------------------------------------------------------------------- final
FROM scratch

ARG VERSION=dev
ARG COMMIT=unknown

LABEL org.opencontainers.image.title="wardend" \
      org.opencontainers.image.description="Bitwarden-compatible server in Go, one static binary with SQLite storage" \
      org.opencontainers.image.source="https://github.com/JanWelker/wardend" \
      org.opencontainers.image.url="https://github.com/JanWelker/wardend" \
      org.opencontainers.image.documentation="https://github.com/JanWelker/wardend" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.vendor="JanWelker" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}"

# Copying a directory's children keeps their modes (0700 /data, sticky /tmp);
# copying the directory itself onto a path would not.
COPY --from=build /rootfs/ /
COPY --from=build --chown=65532:65532 /owned/ /
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=webvault /out/web-vault /web-vault
COPY --from=build /out/wardend /wardend

ENV WARDEND_DATA_DIR=/data \
    WARDEND_LISTEN_ADDR=:8080 \
    WARDEND_WEB_VAULT_DIR=/web-vault

USER 65532:65532
EXPOSE 8080
VOLUME /data
# No shell in scratch, so the binary probes itself: `wardend healthcheck`
# does GET http://127.0.0.1:<port>/alive and exits non-zero on failure.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/wardend", "healthcheck"]
ENTRYPOINT ["/wardend"]
