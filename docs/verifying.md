# Verifying a release

Every release is built by the release workflow (`.github/workflows/release.yml`). This page
is the one place that lists how to check what you downloaded. The commands need
[cosign](https://github.com/sigstore/cosign) and the [GitHub CLI](https://cli.github.com/).

What is published, and how each part is checked:

| Artifact | Cosign signature | Build provenance attestation | Check with |
| --- | --- | --- | --- |
| Container image | yes | yes | `cosign verify`, `gh attestation verify` |
| Helm chart | yes | releases after 0.1.3 | `cosign verify`, `gh attestation verify` |
| Binary archives, SBOM, `SHA256SUMS` | no | yes | `gh attestation verify`, `sha256sum -c` |

The signatures are keyless: with the options below, both checks prove that the artifact was
built by that workflow on the `main` branch of `JanWelker/wardend`. Without
`--signer-workflow` and `--source-ref`, `gh attestation verify` accepts an attestation made by
any workflow of the repository, on any branch. They do not prove that the code is free of bugs, and
the project has had no independent audit (see [SECURITY.md](../SECURITY.md)).

## SLSA build level

The build provenance attestations are [SLSA v1](https://slsa.dev/spec/v1.2/) provenance
(predicate type `https://slsa.dev/provenance/v1`), made by `actions/attest-build-provenance`
on GitHub-hosted runners and signed with the workflow's own short-lived identity.

| Artifact | SLSA level |
| --- | --- |
| Container image, binary archives, SBOM, `SHA256SUMS` | Build Level 2 |
| Helm chart, releases after 0.1.3 | Build Level 2 |
| Helm chart, releases 0.1.0 to 0.1.3 | none: signed with cosign, no provenance |

Build Level 3 is not claimed: the provenance is created in the same job that runs the publish
steps, not by a separate generator the build cannot influence.

What a verifier should expect in the predicate of every attestation:

| Field | Value |
| --- | --- |
| `runDetails.builder.id` | `https://github.com/JanWelker/wardend/.github/workflows/release.yml@refs/heads/main` |
| `buildDefinition.buildType` | `https://actions.github.io/buildtypes/workflow/v1` |
| `buildDefinition.externalParameters.workflow` | `repository` `https://github.com/JanWelker/wardend`, `path` `.github/workflows/release.yml`, `ref` `refs/heads/main` |
| `buildDefinition.internalParameters.github.runner_environment` | `github-hosted` |
| `buildDefinition.resolvedDependencies` | `git+https://github.com/JanWelker/wardend@refs/heads/main` with the commit as `digest.gitCommit` |
| `runDetails.metadata.invocationId` | the URL of the workflow run and attempt |

The attestation's subject is the artifact: the image or chart digest in the registry, or the
SHA-256 of the file. `gh attestation verify` checks the subject, the builder and the source ref
with the options below; `--format json` prints the whole statement.

The commit in `resolvedDependencies` is the commit of the release (its tag), with one exception:
a chart whose release run stopped before the chart was finished is completed later by a
recovery run of the same workflow, and its attestation names the commit `main` was at then.
That chart still holds exactly the files packaged from the release tag and pins the image of
that release, whose own attestation names the release commit.

## Container image

The release notes of each release give the image digest.

```sh
cosign verify ghcr.io/janwelker/wardend@sha256:<digest> \
  --certificate-identity https://github.com/JanWelker/wardend/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/janwelker/wardend@sha256:<digest> --repo JanWelker/wardend \
  --signer-workflow JanWelker/wardend/.github/workflows/release.yml \
  --source-ref refs/heads/main --deny-self-hosted-runners
```

The second command checks the build provenance attestation. To also check the commit the
release was built from, add `--source-digest <commit>`, the commit of the release's tag
(`git rev-parse <version>^{commit}` in a clone).

### Web vault

The image serves the pre-built web vault of
[dani-garcia/bw_web_builds](https://github.com/dani-garcia/bw_web_builds) from `/web-vault`.
The archive it was unpacked from is named in the image labels, which are part of the image
configuration and so covered by the digest that is signed and attested:

| Label | Value |
| --- | --- |
| `io.github.janwelker.wardend.web-vault.name` | `bw_web_<version>.tar.gz` |
| `io.github.janwelker.wardend.web-vault.version` | the bw_web_builds release, e.g. `v2026.10.1` |
| `io.github.janwelker.wardend.web-vault.sha256` | SHA-256 of the archive |
| `io.github.janwelker.wardend.web-vault.url` | the release asset the archive was downloaded from |

```sh
docker buildx imagetools inspect ghcr.io/janwelker/wardend@sha256:<digest> \
  --format '{{json .Image}}' | jq '.[].config.Labels'
```

The release SBOM (`wardend_<version>_sbom.spdx.json`, attested) lists the same archive as the
package `web-vault` with the same version and checksum. The image build checks the archive
against that checksum and against the bw_web_builds signing key before unpacking it. The
JavaScript source maps (`*.map`) of the archive are not copied into the image; every other
file is.

## Binaries, SBOM and checksums

The archives, the SPDX SBOM (`wardend_<version>_sbom.spdx.json`) and `SHA256SUMS` are not signed
with cosign. They carry build provenance attestations:

```sh
gh attestation verify wardend_<version>_linux_amd64.tar.gz --repo JanWelker/wardend \
  --signer-workflow JanWelker/wardend/.github/workflows/release.yml \
  --source-ref refs/heads/main --deny-self-hosted-runners
sha256sum -c --strict SHA256SUMS
```

## Helm chart

The release workflow publishes the chart as `oci://ghcr.io/janwelker/charts/wardend`. It sets
the chart version to the release version, pins the image digest of the same release in the
chart's values, signs the chart with cosign (same identity as the image) and stores a build
provenance attestation next to it in the registry. The charts of releases 0.1.0 to 0.1.3 are
signed; only charts released after 0.1.3 carry the attestation.

`helm pull` prints the chart digest to verify:

```sh
helm pull oci://ghcr.io/janwelker/charts/wardend --version <version>
cosign verify ghcr.io/janwelker/charts/wardend@sha256:<digest> \
  --certificate-identity https://github.com/JanWelker/wardend/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/janwelker/charts/wardend@sha256:<digest> --repo JanWelker/wardend \
  --signer-workflow JanWelker/wardend/.github/workflows/release.yml \
  --source-ref refs/heads/main --deny-self-hosted-runners
```

Then check that the image the chart pins (`image.digest`, shown by
`helm show values oci://ghcr.io/janwelker/charts/wardend --version <version>`) is the image
digest of the same release, and verify that image as above.
