data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id   = data.aws_caller_identity.current.account_id
  partition    = data.aws_partition.current.partition
  account_root = "arn:${local.partition}:iam::${local.account_id}:root"

  auditor_principals     = length(var.auditor_trusted_principal_arns) > 0 ? var.auditor_trusted_principal_arns : [local.account_root]
  break_glass_principals = length(var.break_glass_trusted_principal_arns) > 0 ? var.break_glass_trusted_principal_arns : [local.account_root]

  # AWS managed policies only. This module defines no inline or customer
  # managed policies, so there is nowhere for an "Action": "*" grant to hide.
  auditor_policy_arns = {
    security_audit = "arn:${local.partition}:iam::aws:policy/SecurityAudit"
    view_only      = "arn:${local.partition}:iam::aws:policy/job-function/ViewOnlyAccess"
  }
  break_glass_policy_arn = "arn:${local.partition}:iam::aws:policy/AdministratorAccess"
}

# ---------------------------------------------------------------------------
# Account password policy (CIS 1.8, 1.9 / FSBP IAM.7)
# max_password_age = 90 satisfies checkov CKV_AWS_9 and FSBP IAM.7. NIST SP
# 800-63B advises against forced rotation; the better fix is to have no IAM
# users at all and use IAM Identity Center, which this policy then rarely
# touches.
# ---------------------------------------------------------------------------

resource "aws_iam_account_password_policy" "this" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  password_reuse_prevention      = 24
  max_password_age               = 90
}

# ---------------------------------------------------------------------------
# IAM Access Analyzer (CIS 1.20): reports resources shared outside the account
# ---------------------------------------------------------------------------

resource "aws_accessanalyzer_analyzer" "this" {
  analyzer_name = "${var.name_prefix}-account-analyzer"
  type          = "ACCOUNT"
  tags          = var.tags
}

# ---------------------------------------------------------------------------
# Auditor role: read-only, MFA required
# ---------------------------------------------------------------------------

resource "aws_iam_role" "auditor" {
  name                 = "${var.name_prefix}-auditor"
  description          = "Read-only security audit access. Requires MFA."
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowAssumeWithRecentMfa"
      Effect    = "Allow"
      Principal = { AWS = local.auditor_principals }
      Action    = "sts:AssumeRole"
      Condition = {
        Bool            = { "aws:MultiFactorAuthPresent" = "true" }
        NumericLessThan = { "aws:MultiFactorAuthAge" = tostring(var.auditor_max_mfa_age_seconds) }
      }
    }]
  })
  tags = merge(var.tags, { AccessLevel = "read-only" })
}

resource "aws_iam_role_policy_attachment" "auditor" {
  for_each = local.auditor_policy_arns

  role       = aws_iam_role.auditor.name
  policy_arn = each.value
}

# ---------------------------------------------------------------------------
# Break-glass role: full admin, MFA required, short session, alerted on use
# (the detect module raises an SNS alert whenever this role is assumed).
# ---------------------------------------------------------------------------

resource "aws_iam_role" "break_glass" {
  name                 = "${var.name_prefix}-break-glass"
  description          = "Emergency administrator access. MFA required. Every use raises an alert."
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowAssumeWithFreshMfa"
      Effect    = "Allow"
      Principal = { AWS = local.break_glass_principals }
      Action    = "sts:AssumeRole"
      Condition = {
        Bool            = { "aws:MultiFactorAuthPresent" = "true" }
        NumericLessThan = { "aws:MultiFactorAuthAge" = tostring(var.break_glass_max_mfa_age_seconds) }
      }
    }]
  })
  tags = merge(var.tags, { AccessLevel = "break-glass" })
}

resource "aws_iam_role_policy_attachment" "break_glass" {
  #checkov:skip=CKV_AWS_274:Break-glass role exists to provide full admin in an emergency; access is MFA-gated, short-lived and alerted on via EventBridge.
  role       = aws_iam_role.break_glass.name
  policy_arn = local.break_glass_policy_arn
}
