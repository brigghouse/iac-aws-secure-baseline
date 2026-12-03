mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

variables {
  name_prefix = "baseline-test"
}

run "password_policy_meets_cis" {
  command = plan

  assert {
    condition     = aws_iam_account_password_policy.this.minimum_password_length >= 14
    error_message = "Minimum password length must be at least 14 (CIS 1.8 / FSBP IAM.7)."
  }

  assert {
    condition     = aws_iam_account_password_policy.this.password_reuse_prevention >= 24
    error_message = "Password reuse prevention must be at least 24 (CIS 1.9)."
  }

  assert {
    condition = alltrue([
      aws_iam_account_password_policy.this.require_lowercase_characters,
      aws_iam_account_password_policy.this.require_uppercase_characters,
      aws_iam_account_password_policy.this.require_numbers,
      aws_iam_account_password_policy.this.require_symbols,
    ])
    error_message = "Password policy must require all four character classes."
  }
}

run "access_analyzer_enabled" {
  command = plan

  assert {
    condition     = aws_accessanalyzer_analyzer.this.type == "ACCOUNT"
    error_message = "An account-level IAM Access Analyzer must exist (CIS 1.20)."
  }
}

run "roles_require_mfa_to_assume" {
  command = plan

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role.auditor.assume_role_policy).Statement :
      s.Condition.Bool["aws:MultiFactorAuthPresent"] == "true"
    ])
    error_message = "Auditor role trust policy must require MFA."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role.break_glass.assume_role_policy).Statement :
      s.Condition.Bool["aws:MultiFactorAuthPresent"] == "true" &&
      tonumber(s.Condition.NumericLessThan["aws:MultiFactorAuthAge"]) <= 900
    ])
    error_message = "Break-glass trust policy must require MFA no older than 15 minutes."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role.break_glass.assume_role_policy).Statement :
      !contains(flatten([s.Principal.AWS]), "*")
    ])
    error_message = "Break-glass role must not trust Principal \"*\"."
  }
}

run "auditor_is_read_only" {
  command = plan

  assert {
    condition = alltrue([
      for a in aws_iam_role_policy_attachment.auditor :
      !endswith(a.policy_arn, "/AdministratorAccess") && !endswith(a.policy_arn, "/PowerUserAccess")
    ])
    error_message = "Auditor role must not have administrator or power-user policies."
  }

  assert {
    condition = toset([for a in aws_iam_role_policy_attachment.auditor : a.policy_arn]) == toset([
      "arn:aws:iam::aws:policy/SecurityAudit",
      "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess",
    ])
    error_message = "Auditor role should carry exactly SecurityAudit and ViewOnlyAccess."
  }
}

run "trusts_named_principals_when_given" {
  command = plan

  variables {
    break_glass_trusted_principal_arns = ["arn:aws:iam::111111111111:user/alice"]
  }

  assert {
    condition     = jsondecode(aws_iam_role.break_glass.assume_role_policy).Statement[0].Principal.AWS == ["arn:aws:iam::111111111111:user/alice"]
    error_message = "Break-glass trust policy should list exactly the supplied principals."
  }
}
