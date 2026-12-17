# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# wardend: static Go binary plus the web vault in a FROM scratch image.
# The Go build runs on the build host's own architecture and cross-compiles,
# so a multi-platform build needs no QEMU.
#
#   docker buildx build --build-arg VERSION=1.2.3 -t wardend .
#
# The release workflow passes VERSION, COMMIT and SOURCE_DATE_EPOCH; the
# defaults are for local builds.

# Pre-built web vault of dani-garcia/bw_web_builds. Renovate bumps the version
# and the checksum together (see renovate.json); the build fails when the
# tarball does not match the checksum. Declared before the first stage: the
# web vault stage downloads this release, and the final stage records it in
# the image labels.
# renovate: datasource=github-release-attachments depName=dani-garcia/bw_web_builds
ARG WEB_VAULT_VERSION=v2026.10.1
ARG WEB_VAULT_SHA256=354de9056c871e48db84975985e7d57c111ac6537bd4e4720488019e8638060f

# ---------------------------------------------------------------- web vault
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS webvault
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
ARG WEB_VAULT_VERSION
ARG WEB_VAULT_SHA256
# The checksum proves the download is the release asset; it does not prove
# upstream made it (Renovate reads it from the same release). Upstream signs
# each tarball (.asc) with the Vaultwarden security key, whose fingerprint
# is published in vaultwarden's SECURITY.md and on keys.openpgp.org. The key
# is pinned here (export-minimal, signing key only, base64) and the build
# fails unless the signature is good and made by exactly this fingerprint.
# A key rotation upstream fails the Renovate bump: replace both values by
# hand after checking the new key against vaultwarden's SECURITY.md.
ARG WEB_VAULT_KEY_FINGERPRINT=13BB3A34C9E380258CE43D595CB150B31F6426BC
ARG WEB_VAULT_KEY=\
mQINBGbIlIoBEAC+n1UcVscGSl8Y+S8udS6KSG4ozyBjACvJyk1DDzgy8eFTHYcGUFlD2XYptCTc\
3Ql9UNQZVNCDq/DWJpdQN+OxSPQdvnaRrLGVxFaAPepeKJbGuvzoKP4GtAu2iF/me0keC2bj9fNl\
v4KL2DU1RMoz41tWY7FcRFOosfGtPkx0Arpdv3sK9CyD78mfRwub+/inSUXtbauMlpXr4Tu934W/\
to1kLFCspXGWuY7Q6rkRAFTSvKLoVaCYRfZrxGs4LF2hLUazIES3rE+qopDMd/INkQZ7Ae4GExui\
iSHJtnJ9q9MnoWBl+yMsjNh8W1UlSQPj06dCrPp95ogWSZTNDaQGhWtEvsLFsRMpeQOMqjHnRZTd\
YA33BFPsM2ne3vvGeeWcQRVq09OSAWozEW8m/T6aOVpId5ZZsRey7uVDIcUX7WrqMlh/Oh01Cj1I\
nv+38tx88+eB4+QWbIUZPB/3SVLFFG9PBPSQk1/l8lnpJsC0ESTbRsOCID9gDge9gSfjtGM+K9+e\
oX8t/uB38G2upbmmla1mXJteN+Cy5z2lRgbNvOl299nAQDXCn/iSrLpoSZURadyoeklGrqSVMILL\
mp9ZVO3TqqADxDPJliTn5TlxtJS838bLl4Rui4DOMmI+aWkBMHU+tA0QIa622F/k8Wd5EZrfOia7\
zpOnjB/80P5uSQARAQABtC9WYXVsdHdhcmRlbiBTZWN1cml0eSA8c2VjdXJpdHlAdmF1bHR3YXJk\
ZW4ub3JnPokCUQQTAQgAOxYhBBO7OjTJ44AljOQ9WVyxULMfZCa8BQJmyJSKAhsDBQsJCAcCAiIC\
BhUKCQgLAgQWAgMBAh4HAheAAAoJEFyxULMfZCa8FHgP/3yDNU+pnaxtDZS9qjmf42PQau5gEULK\
GPRjAx3mYs4IgQtAQhAshoM8dRywCQxNGizOvP1pReOj0tKr0GCLlPWaULjdqLUQz1eYTYhVV3nw\
ltOUQlJpxpIGPoOSStLelWAgqGuEvgsAOUZFIr/ADJ2NxnHcMLzpzkLMyQcAxbZm2vbN1HU3h7Lh\
PnzzZSjPFxPbPuSf6vPfC1wilJFm9fYcZPATwf9Opm7JYEK3pgE1jMZl9ewX1NrMeJm/4W8rUMvh\
MiJD7QlxWiBXCMP77oOpiH3xLsMpaLWrnhswYyYnG10VebFQbMkP4dOe9/Mz55qf8vuMJyDi2Wc+\
Ez9QdXzt3XF6f9daMM9zvBhcn7hmaLuIyelOrJy+9vVrbX7Yv1HKic1L6W4X9gfoP9WIPvHXoU4W\
whc/7AshDhrl2Npz+o85gOddDtBqxHQEqPQ4rb+qKYfG9J96NgimZXek1AxCEFK9wtGaYU9AXBSy\
pI22NQ/RVsR9vPxBG7FSHOzbRw4p1CczWdLcPaX1voAlQuEtD9czSPhPHS1otxkMyu/KZhpy5+T2\
clHJVEnd8xWd08s0hhpK0WhQg+kKH0LiCJar8d07r39rSaqNSYDeWytEE1vkBHn3HISow21syz65\
9ZtvI1NHi47agOAyGqnyI8dCSz3SA0SCaWvXaI87IC4S
ADD --checksum=sha256:${WEB_VAULT_SHA256} \
    https://github.com/dani-garcia/bw_web_builds/releases/download/${WEB_VAULT_VERSION}/bw_web_${WEB_VAULT_VERSION}.tar.gz \
    /tmp/web-vault.tar.gz
# No checksum: the signature check below is what makes it trustworthy.
ADD https://github.com/dani-garcia/bw_web_builds/releases/download/${WEB_VAULT_VERSION}/bw_web_${WEB_VAULT_VERSION}.tar.gz.asc \
    /tmp/web-vault.tar.gz.asc
# The web vault's licence (GPL-3.0), from the same release of bw_web_builds.
# The file has not changed since 2018; the checksum makes a change visible.
ADD --checksum=sha256:3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986 \
    https://raw.githubusercontent.com/dani-garcia/bw_web_builds/${WEB_VAULT_VERSION}/LICENSE.txt \
    /tmp/web-vault-LICENSE.txt
# gpgv comes from the Alpine release of the pinned base image (apk verifies
# Alpine's signatures); pinning its package revision would break the build at
# every Alpine point release, and its only output used here is the signer's
# fingerprint, checked against the pinned one.
# The tarball holds a single top-level web-vault/ directory. Its JavaScript
# source maps (*.map, about half of the unpacked size) are left out: only a
# browser's developer tools ask for them, and the sources they hold are the
# ones linked in the NOTICE.
# hadolint ignore=DL3018
RUN apk add --no-cache gpgv \
 && printf '%s' "$WEB_VAULT_KEY" | base64 -d > /tmp/web-vault-key.gpg \
 && signer="$(gpgv --status-fd 1 --keyring /tmp/web-vault-key.gpg /tmp/web-vault.tar.gz.asc /tmp/web-vault.tar.gz | awk '$2 == "VALIDSIG" {print $NF}')" \
 && if [ "$signer" != "$WEB_VAULT_KEY_FINGERPRINT" ]; then echo "web vault: no good signature by ${WEB_VAULT_KEY_FINGERPRINT}" >&2; exit 1; fi \
 && mkdir -p /out/licenses/web-vault \
 && tar -xzf /tmp/web-vault.tar.gz -C /out \
 && test -f /out/web-vault/index.html \
 && find /out/web-vault -type f -name '*.map' -exec rm -f {} + \
 && cp /tmp/web-vault-LICENSE.txt /out/licenses/web-vault/LICENSE.txt \
 && printf '%s\n' \
    "The web vault in /web-vault is the build of the Bitwarden web client published by" \
    "dani-garcia/bw_web_builds as release ${WEB_VAULT_VERSION}" \
    "(bw_web_${WEB_VAULT_VERSION}.tar.gz, SHA-256 ${WEB_VAULT_SHA256})," \
    "without its source maps (*.map)," \
    "under the GNU General Public License version 3 (LICENSE.txt here)." \
    "Source: the build scripts and patches at" \
    "https://github.com/dani-garcia/bw_web_builds/tree/${WEB_VAULT_VERSION}" \
    "and the Bitwarden clients release they build, https://github.com/bitwarden/clients." \
    "The licences of the JavaScript libraries bundled in it are the *.LICENSE.txt files in /web-vault." \
    > /out/licenses/web-vault/NOTICE

# -------------------------------------------------------------------- build
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build
# Fail instead of downloading a different toolchain than the pinned image.
# GOWORK=off: the module alone (go.mod, go.sum) decides the build, never a
# go.work file in the build context.
ENV GOTOOLCHAIN=local \
    GOWORK=off \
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

# Licence texts that travel with the binary: this project's, the Go standard
# library's, and the files at the root of every module compiled into it
# (LICENSE, LICENCE, COPYING, NOTICE, PATENTS, AUTHORS and their variants).
# A module without any of them fails the build. The release workflow puts the
# same set into the binary archives (binaries job): keep the two in step.
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
RUN --mount=type=cache,target=/go/pkg/mod \
    out=/out/licenses; \
    mkdir -p "$out/wardend" "$out/go"; \
    cp LICENSE "$out/wardend/"; \
    cp "$(go env GOROOT)/LICENSE" "$(go env GOROOT)/PATENTS" "$out/go/"; \
    GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go list -mod=readonly -deps \
      -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/wardend \
      | sort -u > /tmp/modules; \
    while read -r mod dir; do \
      mkdir -p "$out/modules/${mod}"; \
      for f in "$dir"/*; do \
        case "$(basename "$f" | tr '[:upper:]' '[:lower:]')" in \
          licen[cs]e*|copying*|notice*|patents*|authors*) cp -R "$f" "$out/modules/${mod}/";; \
        esac; \
      done; \
      if [ -z "$(ls -A "$out/modules/${mod}")" ]; then echo "no licence file in module ${mod}" >&2; exit 1; fi; \
    done < /tmp/modules; \
    test -s /tmp/modules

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
# The labels name the web vault archive /web-vault was unpacked from (the
# same values as the release SBOM's web-vault package). They are part of the
# image configuration, so the image digest, which the signature and the build
# provenance attestation cover, covers them too.
FROM scratch

ARG VERSION=dev
ARG COMMIT=unknown
ARG WEB_VAULT_VERSION
ARG WEB_VAULT_SHA256

LABEL org.opencontainers.image.title="wardend" \
      org.opencontainers.image.description="Bitwarden-compatible server in Go, one static binary with SQLite or PostgreSQL storage" \
      org.opencontainers.image.source="https://github.com/JanWelker/wardend" \
      org.opencontainers.image.url="https://github.com/JanWelker/wardend" \
      org.opencontainers.image.documentation="https://github.com/JanWelker/wardend" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.vendor="JanWelker" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      io.github.janwelker.wardend.web-vault.name="bw_web_${WEB_VAULT_VERSION}.tar.gz" \
      io.github.janwelker.wardend.web-vault.version="${WEB_VAULT_VERSION}" \
      io.github.janwelker.wardend.web-vault.sha256="${WEB_VAULT_SHA256}" \
      io.github.janwelker.wardend.web-vault.url="https://github.com/dani-garcia/bw_web_builds/releases/download/${WEB_VAULT_VERSION}/bw_web_${WEB_VAULT_VERSION}.tar.gz"

# Copying a directory's children keeps their modes (0700 /data, sticky /tmp);
# copying the directory itself onto a path would not.
COPY --from=build /rootfs/ /
COPY --from=build --chown=65532:65532 /owned/ /
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=webvault /out/web-vault /web-vault
# Licence texts and notices of everything in the image (see the stages above).
COPY --from=build /out/licenses/ /licenses/
COPY --from=webvault /out/licenses/ /licenses/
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
