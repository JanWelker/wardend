# Verifying a release

Every release is built by the release workflow (`.github/workflows/release.yml`). This page
is the one place that lists how to check what you downloaded. The commands need
[cosign](https://github.com/sigstore/cosign) and the [GitHub CLI](https://cli.github.com/).

What is published, and how each part is checked:

| Artifact | Cosign signature | Build provenance attestation | Check with |
| --- | --- | --- | --- |
| Container image | yes | yes | `cosign verify`, `gh attestation verify` |
| Helm chart | yes (not for 0.1.0, see below) | no | `cosign verify` |
| Binary archives, SBOM, `SHA256SUMS` | no | yes | `gh attestation verify`, `sha256sum -c` |

The signatures are keyless: with the options below, both checks prove that the artifact was
built by that workflow on the `main` branch of `JanWelker/wardend`. Without
`--signer-workflow` and `--source-ref`, `gh attestation verify` accepts an attestation made by
any workflow of the repository, on any branch. They do not prove that the code is free of bugs, and
the project has had no independent audit (see [SECURITY.md](../SECURITY.md)).

## Container image

The release notes of each release give the image digest.

```sh
cosign verify ghcr.io/janwelker/wardend@sha256:<digest> \
  --certificate-identity https://github.com/JanWelker/wardend/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/janwelker/wardend@sha256:<digest> --repo JanWelker/wardend \
  --signer-workflow JanWelker/wardend/.github/workflows/release.yml \
  --source-ref refs/heads/main
```

The second command checks the build provenance attestation. To also check the commit the
release was built from, add `--source-digest <commit>`, the commit of the release's tag
(`git rev-parse <version>^{commit}` in a clone).

## Binaries, SBOM and checksums

The archives, the SPDX SBOM (`wardend_<version>_sbom.spdx.json`) and `SHA256SUMS` are not signed
with cosign. They carry build provenance attestations:

```sh
gh attestation verify wardend_<version>_linux_amd64.tar.gz --repo JanWelker/wardend \
  --signer-workflow JanWelker/wardend/.github/workflows/release.yml \
  --source-ref refs/heads/main
sha256sum -c --strict SHA256SUMS
```

## Helm chart

The release workflow publishes the chart as `oci://ghcr.io/janwelker/charts/wardend`. It sets
the chart version to the release version, pins the image digest of the same release in the
chart's values, and signs the chart with cosign (same identity as the image). No build
provenance attestation is created for the chart.

`helm pull` prints the chart digest to verify:

```sh
helm pull oci://ghcr.io/janwelker/charts/wardend --version <version>
cosign verify ghcr.io/janwelker/charts/wardend@sha256:<digest> \
  --certificate-identity https://github.com/JanWelker/wardend/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### Known exception: chart 0.1.0 is not signed

The chart of release 0.1.0 was pushed but not signed, because of a bug in the release
pipeline that has been fixed since. `cosign verify` of the 0.1.0 chart fails for that reason.
Charts of the following releases are signed. For 0.1.0, verify the image the chart pins
instead: the digest is in the chart's values (`image.digest`, shown by
`helm show values oci://ghcr.io/janwelker/charts/wardend --version 0.1.0`) and is the image
digest of the 0.1.0 release. Then run the image commands above with that digest.

Only the latest release is supported ([SECURITY.md](../SECURITY.md)), so this note will be
removed once a newer release exists.
