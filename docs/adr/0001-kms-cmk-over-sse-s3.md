# ADR 0001: One customer managed KMS key instead of SSE-S3

Status: accepted

## Context

CloudTrail logs, AWS Config snapshots, the CloudTrail and VPC flow log groups
and the SNS alert topic all hold security data. AWS encrypts S3 objects and
log groups by default, with keys AWS owns (SSE-S3 for S3).

With AWS-owned keys, anyone with `s3:GetObject` on the bucket can read the
logs. Access is controlled in one place only, and AWS-owned key use is not
recorded in CloudTrail.

## Decision

Create one customer managed KMS key (`modules/kms`) with automatic rotation,
and use it for the trail, the log bucket, both log groups, Config delivery and
the SNS topic. The key policy grants each AWS service only the actions it
needs, scoped by `aws:SourceAccount` or an encryption-context condition.

## Consequences

- Reading logs needs both S3 read and `kms:Decrypt`: two independent
  permissions, which limits the damage of an over-broad S3 grant.
- Every decrypt is recorded in CloudTrail, so log access can be audited.
- CIS 3.5 (CloudTrail SSE-KMS) and 3.6 (key rotation) are met.
- Cost: 1 USD/month per key, plus 1 USD/month for each of the first two
  rotations (see the Cost section of the README). Request charges apply above
  the KMS free tier.
- One key is a shared dependency: if the key policy is broken or the key is
  scheduled for deletion, all log delivery stops. The 30-day deletion window
  is the default for this reason. A larger organisation would use separate
  keys per data class.
- The S3 server access log bucket cannot use SSE-KMS (S3 log delivery only
  supports SSE-S3). It is the single documented exception, in both checkov
  (`CKV_AWS_145` skip) and `policy/s3.rego` (`exceptions`).
