"""Prove the tests can fail.

Each mutation breaks one security control in a temporary copy of the
repository and runs the check that is supposed to catch it. The script
fails if any mutation survives (that is, the check still passes).

    python3 scripts/mutation_check.py            # all mutations
    python3 scripts/mutation_check.py --only tf  # terraform test mutations
    python3 scripts/mutation_check.py --only policy

Needs terraform, and for policy mutations also conftest. Set
TF_PLUGIN_CACHE_DIR to avoid downloading the AWS provider once per copy.
"""

import argparse
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


@dataclass
class Mutation:
    name: str
    file: str
    old: str
    new: str
    kind: str  # "tf" (terraform test in `target`) or "policy" (conftest on dev plan)
    target: str = ""


SSH_RULE = (
    'ingress = [{ from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"], '
    'ipv6_cidr_blocks = [], prefix_list_ids = [], security_groups = [], self = false, description = "x" }]'
)

MUTATIONS = [
    Mutation("trail not multi-region", "modules/logging/main.tf",
             "is_multi_region_trail         = true", "is_multi_region_trail         = false", "tf", "modules/logging"),
    Mutation("trail log validation off", "modules/logging/main.tf",
             "enable_log_file_validation    = true", "enable_log_file_validation    = false", "tf", "modules/logging"),
    Mutation("bucket public access block relaxed", "modules/logging/main.tf",
             "bucket                  = aws_s3_bucket.trail.id\n  block_public_acls       = true",
             "bucket                  = aws_s3_bucket.trail.id\n  block_public_acls       = false", "tf", "modules/logging"),
    Mutation("non-TLS deny removed", "modules/logging/main.tf",
             'Effect    = "Deny"\n        Principal = "*"\n        Action    = "s3:*"\n        Resource  = [local.trail_bucket_arn',
             'Effect    = "Allow"\n        Principal = "*"\n        Action    = "s3:*"\n        Resource  = [local.trail_bucket_arn',
             "tf", "modules/logging"),
    Mutation("KMS rotation off", "modules/kms/main.tf",
             "enable_key_rotation     = true", "enable_key_rotation     = false", "tf", "modules/kms"),
    Mutation("default SG allows SSH", "modules/network/main.tf", "ingress = []", SSH_RULE, "tf", "modules/network"),
    Mutation("flow logs only REJECT", "modules/network/main.tf",
             'traffic_type             = "ALL"', 'traffic_type             = "REJECT"', "tf", "modules/network"),
    Mutation("NACL opens SSH", "modules/network/main.tf",
             "in_https = { egress = false, rule_number = 100, from = 443, to = 443 }",
             "in_https = { egress = false, rule_number = 100, from = 22, to = 443 }", "tf", "modules/network"),
    Mutation("auditor without MFA", "modules/iam/main.tf",
             'Principal = { AWS = local.auditor_principals }\n      Action    = "sts:AssumeRole"\n      Condition = {\n'
             '        Bool            = { "aws:MultiFactorAuthPresent" = "true" }',
             'Principal = { AWS = local.auditor_principals }\n      Action    = "sts:AssumeRole"\n      Condition = {\n'
             '        Bool            = { "aws:MultiFactorAuthPresent" = "false" }', "tf", "modules/iam"),
    Mutation("weak password length", "modules/iam/main.tf",
             "minimum_password_length        = 14", "minimum_password_length        = 8", "tf", "modules/iam"),
    Mutation("GuardDuty disabled", "modules/detect/main.tf",
             "enable                       = true", "enable                       = false", "tf", "modules/detect"),
    Mutation("GuardDuty alerts on MEDIUM", "modules/detect/main.tf",
             'numeric = [">=", var.guardduty_alert_min_severity]', 'numeric = [">=", 4]', "tf", "modules/detect"),
    Mutation("SCP allows leaving org", "environments/org/main.tf",
             '"organizations:LeaveOrganization"', '"organizations:DescribeOrganization"', "tf", "environments/org"),
    Mutation("SCP drops IMDSv2", "environments/org/main.tf",
             '"ec2:MetadataHttpTokens" = "required"', '"ec2:MetadataHttpTokens" = "optional"', "tf", "environments/org"),
    # Policy-as-code: conftest against a real plan of environments/dev.
    Mutation("policy: default SG allows SSH", "modules/network/main.tf", "ingress = []", SSH_RULE, "policy"),
    Mutation("policy: flow log group without KMS", "modules/network/main.tf",
             "  kms_key_id        = var.kms_key_arn\n  tags              = var.tags\n}\n\nresource \"aws_iam_role\" \"flow_logs\"",
             "  tags              = var.tags\n}\n\nresource \"aws_iam_role\" \"flow_logs\"", "policy"),
    Mutation("policy: trail bucket SSE-S3", "modules/logging/main.tf",
             'sse_algorithm     = "aws:kms"\n      kms_master_key_id = var.kms_key_arn',
             'sse_algorithm     = "AES256"', "policy"),
    Mutation("policy: wildcard IAM policy", "modules/network/main.tf",
             'Resource = ["${local.flow_log_group_arn}:*"]', 'Resource = ["*"]\n      Action = "*"', "policy"),
    Mutation("policy: AdministratorAccess on auditor", "modules/iam/main.tf",
             "policy_arn = each.value", 'policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"', "policy"),
]


def run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def check_catches(m: Mutation, work: Path) -> bool:
    if m.kind == "tf":
        target = work / m.target
        init = run(["terraform", "init", "-backend=false", "-input=false"], target)
        if init.returncode != 0:
            print(init.stderr)
            raise SystemExit(f"init failed for {m.target}")
        return run(["terraform", "test"], target).returncode != 0
    plan = work / "plan.json"
    rendered = run(["./scripts/plan-json.sh", "environments/dev", str(plan)], work)
    if rendered.returncode != 0:
        # The mutation broke the configuration itself, so the policy was
        # never exercised. Treat that as a broken mutation, not a catch.
        print(f"    plan failed to render: {rendered.stderr.strip()[-300:]}")
        return False
    return run(["conftest", "test", "--all-namespaces", "--policy", "policy", str(plan)], work).returncode != 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", choices=["tf", "policy"])
    args = parser.parse_args()

    survivors = []
    with tempfile.TemporaryDirectory(prefix="mutation-") as tmp:
        work = Path(tmp) / "repo"
        shutil.copytree(REPO, work, ignore=shutil.ignore_patterns(".git", ".terraform", ".plans", ".tf-plugin-cache"))
        for m in MUTATIONS:
            if args.only and m.kind != args.only:
                continue
            path = work / m.file
            original = path.read_text()
            if original.count(m.old) != 1:
                print(f"BROKEN  {m.name}: pattern found {original.count(m.old)} times in {m.file}")
                survivors.append(m.name)
                continue
            path.write_text(original.replace(m.old, m.new))
            try:
                caught = check_catches(m, work)
            finally:
                path.write_text(original)
            print(f"{'caught ' if caught else 'SURVIVED'} {m.name}")
            if not caught:
                survivors.append(m.name)

    if survivors:
        print(f"\n{len(survivors)} mutation(s) not caught: {', '.join(survivors)}")
        return 1
    print("\nAll mutations caught.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
