# Security policy

wardend stores password vaults, so vulnerabilities in it matter. Thank you for
reporting them responsibly.

wardend is a young project and has not had an independent security review. 0.1.0 is its first
release. Treat it accordingly. What the server can and cannot protect is described in
[docs/security-model.md](docs/security-model.md).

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

## Vulnerable dependencies

Dependencies, the base image and the Go toolchain are kept current by Renovate. A security update
does not wait out the usual release age; a minor or patch update merges when the required checks
pass, and a major one waits for review. `govulncheck` runs on pull requests that change Go code or
dependencies and on every push to `main`, and the image scan (Trivy) fails a build on a fixable
high or critical finding.

The target, for a project with one maintainer and no service level:

- A vulnerability in a dependency that wardend's code reaches (`govulncheck` reports a called
  function), or a fixable high or critical finding in the image: the fix is released within 7 days
  of the fixed version being published.
- Any other advisory against a dependency: fixed within 30 days, or noted with the reason it does
  not affect wardend.
- When no fixed version exists yet, the dependency is tracked in an issue, or in a security
  advisory when users must act, until it does.

Only the latest release gets the fix, as under Supported versions.

## Verifying a release

The container image and the Helm chart are signed with cosign by the release workflow. The
image, the binary archives, the SBOM and `SHA256SUMS` also have GitHub build provenance
attestations (the binaries are not signed with cosign). The commands, and one exception (the
chart of 0.1.0 is not signed), are in [docs/verifying.md](docs/verifying.md).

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
