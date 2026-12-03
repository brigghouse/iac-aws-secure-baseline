# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub: open the
repository's **Security** tab and choose **Report a vulnerability**. Do not
open a public issue for anything that could weaken a deployment of this
baseline.

Useful details: the file and resource affected, what an attacker could do,
and the AWS documentation or test that shows it. I aim to reply within seven
days.

## Scope

In scope:

- A control in this repository that does not do what the README says it does
  (for example a policy that is broader than described).
- A gap in the tests or policies that lets an insecure change pass CI.
- Supply-chain issues in the CI workflow.

Out of scope: vulnerabilities in AWS services, Terraform, or the scanning
tools themselves. Report those to their maintainers.

## How this repository protects itself

- Every third-party GitHub Action is pinned to a full commit SHA, and the
  workflow token is read-only (`permissions: contents: read`).
- Tools downloaded in CI (opa, conftest, actionlint) are checked against
  SHA-256 checksums from their release pages.
- Provider versions are locked with hashes for four platforms in
  `environments/*/.terraform.lock.hcl`.
- Dependabot proposes weekly updates for actions and Terraform providers.
- No credentials are used anywhere in CI. The repository contains no real
  account IDs: `111111111111` is a placeholder.

## Supported versions

Only the `main` branch is maintained.
