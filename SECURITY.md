# Security policy

wardend stores password vaults, so vulnerabilities in it matter. Thank you for
reporting them responsibly.

## Reporting a vulnerability

Report vulnerabilities through GitHub's private vulnerability reporting:
open the repository's **Security** tab and choose **Report a vulnerability**,
or go to
<https://github.com/JanWelker/wardend/security/advisories/new>.

Do not open a public issue or pull request for a vulnerability.

Please include:

- what the problem is and which part of wardend it is in (an endpoint, the
  authentication, storage, the image, the release workflow);
- the version, from the image tag or `wardend --version`;
- steps to reproduce, and what an attacker gains.

You get an answer within a few days. This is a project maintained by one
person, so there is no service level. A confirmed problem is fixed in a new
release and credited in the advisory, unless you prefer otherwise.

## Supported versions

Only the latest release gets fixes. Upgrade to the latest version to get one.

## Verifying a release

Images and binaries are built by the release workflow, signed with cosign
(keyless) and carry SLSA build provenance attestations:

```sh
cosign verify ghcr.io/janwelker/wardend@sha256:<digest> \
  --certificate-identity https://github.com/JanWelker/wardend/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/janwelker/wardend@sha256:<digest> --repo JanWelker/wardend
```

The Helm chart is signed the same way (cosign, keyless, same identity) but carries no
build provenance attestation; see the README for the command.

## Scope

In scope: the server, its API, the container image, the Helm chart and the release pipeline.

Out of scope: the official Bitwarden clients and the web vault bundled in the
image (report those to Bitwarden and to `dani-garcia/bw_web_builds`), and
deployments that run wardend without TLS in front of it or expose it with a
weakened configuration.

With single sign-on, the identity provider decides who may log in as whom: whoever
controls it (or an account at it linked to a wardend user) can open that user's
session. The vault itself stays encrypted with the master password, which the
provider never sees.

wardend is not affiliated with Bitwarden Inc.
