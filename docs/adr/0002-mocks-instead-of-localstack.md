# ADR 0002: Terraform mock providers instead of LocalStack

Status: accepted

## Context

The baseline has to be checked on every pull request without an AWS account,
credentials or spend. Two common options:

1. LocalStack: run `terraform apply` against an emulated AWS.
2. Terraform's own test framework with `mock_provider "aws"` and
   `command = plan` (Terraform 1.7 and later).

GuardDuty, Security Hub, Config, Access Analyzer and Organizations are either
missing from LocalStack Community or emulated with limited fidelity. A green
apply against an emulator would suggest more than it proves.

## Decision

- Unit-level checks use `terraform test` with mocked providers, asserting on
  values that are known at plan time (`modules/*/tests`, `environments/*/tests`).
- Policies and ARNs are built from names (`locals`) instead of read back from
  resources, so they are known at plan time and can be asserted on.
- For policy-as-code, the real AWS provider produces a real plan. The only
  AWS call it needs, `sts:GetCallerIdentity`, is answered by a small local
  stub (`scripts/sts_stub.py`). Conftest checks the JSON plan.

## Consequences

- CI runs in a few minutes with no secrets and no cloud cost.
- Tests prove the configuration says what we intend. They do not prove AWS
  accepts it: IAM policy grammar, KMS key policy lock-out, service quotas and
  eventual consistency are only tested by a real apply. This is stated under
  Limits in the README.
- Values computed by AWS (ARNs of new resources, IDs) are unknown in the plan.
  Assertions avoid them; one IAM policy that depends on the KMS key ARN is
  reported by Conftest as a warning rather than silently passed.
- Every assertion was checked by mutation: breaking the control makes the
  test fail (see the README).
