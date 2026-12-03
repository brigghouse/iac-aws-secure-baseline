# iac-aws-secure-baseline

[![ci](https://github.com/brigghouse/iac-aws-secure-baseline/actions/workflows/ci.yml/badge.svg)](https://github.com/brigghouse/iac-aws-secure-baseline/actions/workflows/ci.yml)

Terraform that lays down a security baseline for an AWS account: audit
logging, a locked-down network, identity guardrails and threat detection, plus
an optional set of AWS Organizations service control policies (SCPs).

Everything is checked in CI **without deploying and without an AWS account**:
unit tests against a mocked provider, OPA/Conftest policies against a real
`terraform plan`, three static scanners, and a mutation check that breaks each
control on purpose to prove the tests notice.

## Why

A new AWS account is open by default: no audit trail beyond 90 days of event
history, no threat detection, a default security group that allows traffic
between its members, and no password rules. The controls that fix this are
well known (CIS AWS Foundations Benchmark, AWS Foundational Security Best
Practices), but they are easy to get slightly wrong: a trail that only covers
one region, a log bucket with one public-access setting left off, a key with
rotation disabled.

This repository encodes those controls as code and treats each one as a
claim that a test has to back up.

## Layout

```
modules/
  kms/       customer managed KMS key with rotation, scoped key policy
  logging/   CloudTrail (multi-region, validated, KMS) -> S3 + CloudWatch Logs
  network/   VPC, 2 AZs, public/private subnets, NACLs, locked default SG, flow logs
  iam/       password policy, Access Analyzer, MFA-only auditor and break-glass roles
  detect/    GuardDuty, Security Hub (CIS + FSBP), AWS Config + rules,
             CIS metric filters/alarms, EventBridge -> encrypted SNS
environments/
  dev/       composes the five modules into a single-account baseline
  org/       three SCPs for AWS Organizations
policy/      Rego policies (Conftest) and their unit tests (opa test)
scripts/     plan rendering with a local STS stub; mutation check
docs/adr/    architecture decision records
```

Each module and environment has a `tests/` folder of `*.tftest.hcl` files.

## Architecture

```mermaid
flowchart LR
  subgraph account["AWS account (environments/dev)"]
    KMS["KMS key<br/>rotation on"]

    subgraph logging["logging"]
      CT["CloudTrail<br/>multi-region, validated"]
      S3["S3 log bucket<br/>BPA, versioned, TLS-only,<br/>lifecycle to Glacier"]
      ACC["S3 access-log bucket"]
      CWL["CloudWatch log group<br/>365 days"]
    end

    subgraph network["network"]
      VPC["VPC, 2 AZs<br/>public + private subnets"]
      NACL["NACLs<br/>no 22/3389 from internet"]
      DSG["default SG: no rules"]
      FL["VPC flow logs"]
    end

    subgraph iam["iam"]
      PP["password policy"]
      AA["Access Analyzer"]
      AUD["auditor role<br/>MFA, read-only"]
      BG["break-glass role<br/>MFA <= 15 min"]
    end

    subgraph detect["detect"]
      GD["GuardDuty"]
      SH["Security Hub<br/>CIS v3.0.0 + FSBP"]
      CFG["AWS Config<br/>recorder + 12 rules"]
      MF["CIS metric filters<br/>+ alarms"]
      EB["EventBridge rules"]
      SNS["SNS topic (KMS)"]
    end

    CT --> S3
    CT --> CWL
    S3 -->|access logs| ACC
    CFG --> S3
    VPC --> FL
    CWL --> MF --> SNS
    GD -->|"severity >= 7"| EB
    CT -.->|"root or no-MFA sign-in, break-glass AssumeRole"| EB
    EB --> SNS
    KMS -.->|encrypts| CT & S3 & CWL & FL & SNS & CFG
  end

  subgraph org["AWS Organizations (environments/org)"]
    SCP["SCPs: protect baseline,<br/>deny root + IMDSv1,<br/>region allow-list"]
  end
  SCP -.->|guardrails| account
```

## Controls and the evidence for each

CIS IDs refer to the CIS AWS Foundations Benchmark v3.0.0 unless marked
v1.4.0. Security Hub control IDs (FSBP column) are the ones AWS uses for the
same check. "Test" names a `run` block in the file shown; checkov and
Conftest entries run in CI on every push.

| Control | Resource | CIS / Security Hub | Test that proves it |
| --- | --- | --- | --- |
| CloudTrail in all regions, read and write management events | `modules/logging` `aws_cloudtrail.this` | CIS 3.1 / CloudTrail.1 | `logging.tftest.hcl` `trail_is_multi_region_validated_and_encrypted`; checkov CKV_AWS_67 |
| CloudTrail log file validation | same | CIS 3.2 / CloudTrail.4 | same run; checkov CKV_AWS_36 |
| CloudTrail encrypted with the KMS key | same | CIS 3.5 / CloudTrail.2 | same run; checkov CKV_AWS_35 |
| CloudTrail delivers to CloudWatch Logs | same, `aws_cloudwatch_log_group.trail` | CloudTrail.5 | same run; checkov CKV2_AWS_10 |
| Access logging on the CloudTrail bucket | `aws_s3_bucket_logging.trail` | CIS 3.4 / CloudTrail.7 | checkov CKV_AWS_18 |
| S3 public access fully blocked, account and bucket level | `aws_s3_account_public_access_block.this`, `aws_s3_bucket_public_access_block.*` | CIS 2.1.4 / S3.1, S3.8 | `trail_bucket_public_access_fully_blocked`; checkov CKV2_AWS_6 |
| Log bucket denies requests without TLS | `aws_s3_bucket_policy.trail` | CIS 2.1.1 / S3.5 | `trail_bucket_policy_denies_non_tls`; Config rule `s3-bucket-ssl-requests-only` |
| Log bucket versioned, SSE-KMS, archived to Glacier | `aws_s3_bucket_versioning.trail`, `..._encryption_configuration.trail`, `..._lifecycle_configuration.trail` | operational (no CIS ID) | `trail_bucket_versioned_and_kms_encrypted`, `lifecycle_archives_to_glacier`; Conftest `terraform.s3` |
| KMS key rotation | `modules/kms` `aws_kms_key.this` | CIS 3.6 / KMS.4 | `kms.tftest.hcl` `key_rotation_is_enabled`; checkov CKV_AWS_7 |
| Key policy has no `*` principal; every service grant is conditioned | same | operational | `key_policy_has_no_public_principal` |
| VPC flow logs capture ALL traffic | `modules/network` `aws_flow_log.this` | CIS 3.7 / EC2.6 | `network.tftest.hcl` `flow_logs_capture_all_traffic_to_encrypted_group`; checkov CKV2_AWS_11 |
| Default security group has no rules | `aws_default_security_group.this` | CIS 5.4 / EC2.2 | `default_security_group_has_no_rules`; checkov CKV2_AWS_12; Config rule `vpc-default-sg-closed` |
| No NACL ingress from the internet to 22 or 3389 | `aws_network_acl_rule.public` | CIS 5.1 / EC2.21 | `nacls_never_expose_ssh_or_rdp_to_the_internet`; Conftest `terraform.network`; checkov CKV_AWS_231, CKV_AWS_232 |
| Subnets never auto-assign public IPs | `aws_subnet.*` | EC2.15 | `subnets_span_two_azs_and_do_not_auto_assign_public_ips`; checkov CKV_AWS_130 |
| Log groups KMS-encrypted, kept at least 365 days | `aws_cloudwatch_log_group.*` | operational | `log_group_encrypted_with_one_year_retention`, `flow_logs_capture_all_traffic_to_encrypted_group`; Conftest `terraform.logs`; checkov CKV_AWS_158, CKV_AWS_338 |
| Password policy: 14+ characters, all classes, reuse 24 | `modules/iam` `aws_iam_account_password_policy.this` | CIS 1.8, 1.9 / IAM.7, IAM.15, IAM.16 | `iam.tftest.hcl` `password_policy_meets_cis`; checkov CKV_AWS_9 to CKV_AWS_15 |
| IAM Access Analyzer | `aws_accessanalyzer_analyzer.this` | CIS 1.20 / IAM.28 | `access_analyzer_enabled` |
| No IAM policy with `Action "*"` on `Resource "*"` | all inline and managed policies | CIS 1.16 / IAM.1 | Conftest `terraform.iam`; checkov CKV_AWS_62, CKV_AWS_63; Config rule `iam-no-admin-inline-policies` |
| Auditor role: MFA required, read-only policies only | `aws_iam_role.auditor` | operational | `roles_require_mfa_to_assume`, `auditor_is_read_only` |
| Break-glass role: MFA no older than 15 minutes, every use alerts | `aws_iam_role.break_glass`, EventBridge `break-glass-assumed` | operational | `roles_require_mfa_to_assume`, `detect.tftest.hcl` `break_glass_use_alerts`; Conftest `terraform.iam` (AdministratorAccess only on break-glass) |
| GuardDuty on, with S3 and EBS malware protection | `modules/detect` `aws_guardduty_detector.this` | GuardDuty.1 | `guardduty_enabled` |
| GuardDuty HIGH and CRITICAL findings go to a KMS-encrypted SNS topic | `aws_cloudwatch_event_rule.this["guardduty-high-critical"]`, `aws_sns_topic.alerts` | operational | `guardduty_high_and_critical_routed_to_encrypted_sns`; checkov CKV_AWS_26 |
| Security Hub with CIS v3.0.0 and FSBP v1.0.0 | `aws_securityhub_standards_subscription.this` | operational | `security_hub_subscribes_to_cis_and_fsbp` |
| AWS Config records all resources including global ones | `aws_config_configuration_recorder.this` | CIS 3.3 / Config.1 | `config_records_everything`; checkov CKV2_AWS_45 |
| Alarm on any root user activity | metric filter + alarm `root-account-usage` | CIS v1.4.0 4.3 / CloudWatch.1 | `root_and_no_mfa_signins_alert` |
| Alarm on console sign-in without MFA | metric filter + alarm `console-signin-without-mfa` | CIS v1.4.0 4.2 / CloudWatch.3 | `root_and_no_mfa_signins_alert` |
| EventBridge alert on root console sign-in and sign-in without MFA | `aws_cloudwatch_event_rule.this[...]` | same intent as the two rows above | `root_and_no_mfa_signins_alert` |
| SCP: accounts cannot leave the organisation | `environments/org` `protect-baseline` | operational | `scp.tftest.hcl` `denies_leaving_org_and_disabling_detective_controls` |
| SCP: CloudTrail, GuardDuty, Config, Security Hub cannot be stopped or deleted | `protect-baseline` | operational | same run |
| SCP: root user denied in member accounts | `deny-root-and-imdsv1` | CIS 1.7 (intent) | `denies_root_user` |
| SCP: EC2 must use IMDSv2 | `deny-root-and-imdsv1` | EC2.8 | `requires_imdsv2` |
| SCP: regional services only in approved regions | `region-allowlist` | operational | `region_allowlist_uses_variable_and_spares_global_services` |
| SCPs within AWS size and count limits | all three | operational | `scps_fit_aws_limits` |

Two kinds of alert cover sign-ins on purpose. The CIS metric filters read the
multi-region trail's single log group, so they see sign-ins from any region.
EventBridge rules only see events in the region where they are deployed, and
console sign-in events are usually recorded in `us-east-1`; they give faster,
richer alerts when the baseline is deployed there. The same applies to the
break-glass alert: `AssumeRole` is recorded in the region of the STS endpoint
the caller used, so the rule only fires for calls made in the deployment
region.

The root-deny SCP also blocks the few tasks that only the root user can do
(for example closing the account or changing some billing settings). Those
need the policy detached from the account for the duration of the task,
which is itself a logged Organizations action.

### Scanner exceptions

Every exception is written next to the resource with its reason, so it shows
up in code review:

| Where | Check | Reason |
| --- | --- | --- |
| `modules/logging` access-log bucket | checkov CKV_AWS_145, trivy AVD-AWS-0132 | S3 server access logging can only deliver to SSE-S3 buckets |
| `modules/logging` access-log bucket | checkov CKV_AWS_18, trivy AVD-AWS-0089 | it is the access-log target; logging it to itself would loop |
| both buckets | checkov CKV_AWS_144, CKV2_AWS_62 | no cross-region replication or event consumers in a single-region baseline |
| `modules/logging` trail | checkov CKV_AWS_252 | per-file SNS delivery notices are noise; alerting is on findings |
| `modules/network` intra-VPC NACL rules | checkov CKV_AWS_352, trivy AVD-AWS-0102 | source is the VPC CIDR only; security groups filter ports |
| `modules/network` default NACL | checkov CKV2_AWS_1 | deliberately attached to nothing and left with no rules |
| `modules/iam` break-glass attachment | checkov CKV_AWS_274 | the role exists to hold admin rights, behind MFA and an alert |
| `modules/detect` GuardDuty | checkov CKV2_AWS_3 | org-wide configuration needs Organizations ([ADR 0003](docs/adr/0003-single-account-first.md)) |
| `policy/s3.rego` | `exceptions` map | access-log bucket, same reason as above; it must still have SSE-S3 |

## What CI runs

`.github/workflows/ci.yml`, on every push to `main` and every pull request.
Third-party actions are pinned to commit SHAs, downloaded binaries are
checksum-verified, and the token is read-only.

| Job | What it checks |
| --- | --- |
| `actionlint` | the workflow itself (with shellcheck on `run:` blocks) |
| `fmt` | `terraform fmt -check -recursive` |
| `validate-test` | `terraform init -backend=false`, `validate` and `test` for all 7 roots (38 `run` blocks) |
| `tflint` | terraform ruleset (preset `all`) and AWS ruleset 0.50.0 |
| `checkov` | all Terraform checks; fails on any finding without an inline skip |
| `trivy` | `trivy config` at HIGH and CRITICAL |
| `policy` | `opa test` (38 Rego unit tests), then Conftest on real plans of `dev` and `org` |
| `mutation` | 19 deliberate breakages; each must make a test or policy fail |
| `summary` | writes a check-to-result table to the job summary |

### How a real plan is produced without AWS

Mocked providers cannot produce a plan JSON, and Conftest needs one.
`scripts/plan-json.sh` runs the real AWS provider with
`skip_credentials_validation` and points its STS endpoint at
`scripts/sts_stub.py`, a local server that answers the one API call the plan
needs (`GetCallerIdentity`) with the placeholder account `111111111111`.
Nothing else in this configuration reads from AWS at plan time. The override
file is copied in for the plan and removed afterwards.

## Running it locally

Tools: Terraform >= 1.7 (CI uses 1.17.3), and for the full set tflint,
checkov, trivy, opa, conftest and actionlint. Versions are pinned at the top
of `ci.yml`.

```sh
make test       # init, validate and terraform test for every module and environment
make tflint
make checkov
make trivy
make policy     # opa test, render plans with the STS stub, conftest
make mutation   # break each control, expect a failure
make all
```

Single module:

```sh
cd modules/logging
terraform init -backend=false
terraform test
```

To deploy (not done by this repository; see Limits):

```sh
cd environments/dev
cp terraform.tfvars.example terraform.tfvars   # set your account ID and e-mail
# add an S3 backend (example in versions.tf), then:
terraform init && terraform plan
```

`allowed_account_ids` makes the provider refuse to run against any other
account.

## Verified locally

On 3 December 2026, on Linux x86_64, with: Terraform 1.17.3, AWS provider
5.100.0, tflint 0.66.0 with tflint-ruleset-aws 0.50.0, checkov 3.4.14,
trivy 0.77.0, OPA 1.23.0, Conftest 0.71.1, actionlint 1.7.12 with
shellcheck 0.12.0.

| Check | Result |
| --- | --- |
| `terraform fmt -check -recursive` | clean |
| `terraform validate`, 7 roots | valid |
| `terraform test`, 7 roots | 38 passed, 0 failed |
| tflint | no issues |
| checkov | 0 failed (skips as listed above) |
| trivy config, HIGH/CRITICAL | 0 findings |
| `opa test policy` | 38/38 passed |
| Conftest on dev and org plans | 0 failures, 1 warning (below) |
| `scripts/mutation_check.py` | 19/19 mutations caught |
| actionlint | no issues |

The Conftest warning is honest, not noise: the AWS Config role's inline
policy references the KMS key ARN, which only exists after apply, so
`terraform.iam` cannot read it at plan time and says so instead of passing it
silently. It is covered by checkov at the HCL level.

## Threat model (STRIDE, short)

Scope: one AWS account running this baseline, plus the CI pipeline that
changes it. Assets: audit logs, the KMS key, IAM roles, alert delivery.

| Threat | Example | Mitigation here | Gap |
| --- | --- | --- | --- |
| **S**poofing | stolen console password used to sign in | password policy; auditor and break-glass roles need MFA; alarm and EventBridge alert on sign-in without MFA | no enforcement that IAM users have MFA (Config rule for that not included); SSO not configured |
| **T**ampering | attacker edits or deletes CloudTrail logs | log file validation; versioned bucket; KMS; SCP denies `StopLogging`/`DeleteTrail` | no S3 Object Lock, so a bucket admin can still delete versions |
| **R**epudiation | admin denies using break-glass | multi-region trail with global events; every break-glass `AssumeRole` alerts | single account: logs live with the workload they audit |
| **I**nformation disclosure | log bucket made public, or read by over-broad role | account and bucket BPA; TLS-only policy; SSE-KMS needs both S3 and KMS grants; Access Analyzer | key policy delegates to account IAM (standard, but broad IAM grants still reach the key) |
| **D**enial of service | detective controls switched off before an attack | SCP `protect-baseline`; Config rules flag drift | in a standalone account (no SCPs), an admin can still disable them |
| **E**levation of privilege | role given `*:*` policy; IMDSv1 credential theft from EC2 | Conftest and checkov block wildcard admin policies; only break-glass holds AdministratorAccess; SCP requires IMDSv2 | IAM changes made outside Terraform are only caught after the fact by Config and Security Hub |

The CI pipeline is part of the attack surface: actions are SHA-pinned, the
token is `contents: read`, binaries are checksum-verified, and CI holds no
cloud credentials at all.

## Cost

Unit prices from the AWS pricing pages, checked 3 December 2026. The pages
quote US East (N. Virginia); London (eu-west-2) is usually slightly higher.
This repository does not run Infracost, because GuardDuty, Security Hub and
Config bill on usage that a plan cannot know.

| Service | Price | Source |
| --- | --- | --- |
| CloudTrail, first copy of management events to S3 | free | [CloudTrail pricing](https://aws.amazon.com/cloudtrail/pricing/) |
| CloudTrail delivery to CloudWatch Logs | 0.25 USD/GB delivered, plus Logs ingestion | same |
| CloudWatch Logs ingestion | 0.50 USD/GB (5 GB/month free) | [CloudWatch pricing](https://aws.amazon.com/cloudwatch/pricing/) |
| CloudWatch alarms (2 here) | 0.10 USD per alarm metric per month; 10 free | same |
| GuardDuty, CloudTrail management events | 4.00 USD per million events | [GuardDuty pricing](https://aws.amazon.com/guardduty/pricing/) |
| GuardDuty, VPC flow and DNS logs | 1.00 USD/GB (first 500 GB) | same |
| GuardDuty S3 protection | 0.80 USD per million S3 data events | same; 30-day free trial |
| AWS Config | 0.003 USD per configuration item; 0.001 USD per rule evaluation (first 100,000) | [Config pricing](https://aws.amazon.com/config/pricing/) |
| Security Hub | per resource unit (Essentials plan); 30-day free trial | [Security Hub pricing](https://aws.amazon.com/security-hub/pricing/) |
| KMS key | 1 USD/month, plus 1 USD/month for each of the first two rotations; 20,000 requests/month free | [KMS pricing](https://aws.amazon.com/kms/pricing/) |

Not deployed: NAT gateways. Private subnets have no internet route; add a NAT
gateway or VPC endpoints per workload.

For a quiet lab account the fixed part is a few US dollars a month (KMS key
and rotations, alarms beyond the free tier). GuardDuty, Config and Security
Hub grow with activity and resource count, and are the lines to watch. Use
the 30-day trials and AWS Budgets before leaving the baseline running.

## Limits

- **Not deployed.** Nothing here has been applied to a real AWS account by
  this repository. The checks prove the configuration says what it should;
  they do not prove AWS accepts it.
- **Mocks do not model AWS.** `terraform test` with `mock_provider` checks
  planned values only. It cannot catch IAM policy grammar errors, a KMS key
  policy that locks out its own services, service quotas, or ordering issues
  that only appear on apply. See [ADR 0002](docs/adr/0002-mocks-instead-of-localstack.md).
- **Single account, not Organizations or Control Tower.** No log archive
  account, delegated administrators, organization trail or Config
  aggregator. `environments/org` adds SCPs only. See
  [ADR 0003](docs/adr/0003-single-account-first.md).
- **Regional services are deployed in one region.** CloudTrail covers every
  region, but GuardDuty, Security Hub, Config, Access Analyzer and the
  EventBridge rules are regional; CIS asks for them in every region in use.
- **CIS mapping is by reading, not certification.** The control IDs above
  are matched against the benchmark text and Security Hub's control list;
  Security Hub's own results after a real deployment are the authority.
- **Plan-time policy checks see only what is known at plan time.** One IAM
  policy depends on an apply-time ARN and is reported as unchecked.

## Decisions

- [ADR 0001: one customer managed KMS key instead of SSE-S3](docs/adr/0001-kms-cmk-over-sse-s3.md)
- [ADR 0002: Terraform mock providers instead of LocalStack](docs/adr/0002-mocks-instead-of-localstack.md)
- [ADR 0003: single-account baseline first](docs/adr/0003-single-account-first.md)

## Licence

MIT. See [LICENSE](LICENSE). Security reports: see [SECURITY.md](SECURITY.md).
