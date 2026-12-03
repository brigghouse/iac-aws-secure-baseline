# ADR 0003: Single-account baseline first, Organizations as an add-on

Status: accepted

## Context

AWS recommends a multi-account layout managed by AWS Organizations, often
through Control Tower, with a dedicated log archive account, a security
tooling account and delegated administrators for GuardDuty, Security Hub and
Config.

Building that needs several real accounts and the management account's
credentials, and cannot be exercised meaningfully in a portfolio repository.

## Decision

- `environments/dev` composes the modules into a baseline for one account. It
  is what most start-ups and lab accounts actually run.
- `environments/org` adds the Organizations layer that does not depend on
  account topology: three service control policies (protect the baseline,
  deny root and IMDSv1, region allow-list), tested for content and for AWS
  limits (5,120 characters per policy; 5 policies per target including
  `FullAWSAccess`).
- Modules take names and ARNs as inputs, so the log bucket and KMS key can
  later move to a log archive account without rewriting the modules.

## Consequences

- No delegated administrator, org-wide GuardDuty auto-enable, organization
  trail or Config aggregator. checkov `CKV2_AWS_3` (GuardDuty org
  configuration) is skipped with this ADR as the reason.
- A compromised administrator of the single account can still disable
  controls. That risk is what the SCPs remove once the account sits in an
  organisation.
- Moving to Control Tower would replace `environments/org` with its own
  guardrails; the modules would remain useful for account-level resources.
