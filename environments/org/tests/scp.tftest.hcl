mock_provider "aws" {}

variables {
  target_ids      = ["ou-ab12-cdef3456"]
  allowed_regions = ["eu-west-2", "eu-west-1"]
}

run "scps_fit_aws_limits" {
  command = plan

  assert {
    condition     = alltrue([for p in aws_organizations_policy.scp : length(p.content) <= 5120])
    error_message = "Each SCP must be at most 5,120 characters."
  }

  assert {
    # FullAWSAccess is attached by default and counts toward the limit of 5.
    condition     = length(aws_organizations_policy.scp) + 1 <= 5
    error_message = "Too many SCPs for one target once FullAWSAccess is counted."
  }

  assert {
    condition     = alltrue([for p in aws_organizations_policy.scp : p.type == "SERVICE_CONTROL_POLICY"])
    error_message = "All policies must be service control policies."
  }

  assert {
    condition = alltrue([
      for p in aws_organizations_policy.scp :
      alltrue([for s in jsondecode(p.content).Statement : s.Effect == "Deny"])
    ])
    error_message = "SCPs here are deny-only guardrails; an Allow would need a deliberate design change."
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.scp) == 3
    error_message = "Each SCP must be attached to the target OU."
  }
}

run "denies_leaving_org_and_disabling_detective_controls" {
  command = plan

  assert {
    condition = contains(
      flatten([for s in jsondecode(aws_organizations_policy.scp["protect-baseline"].content).Statement : s.Action]),
      "organizations:LeaveOrganization"
    )
    error_message = "protect-baseline must deny organizations:LeaveOrganization."
  }

  assert {
    condition = alltrue([
      for a in [
        "cloudtrail:StopLogging",
        "cloudtrail:DeleteTrail",
        "guardduty:DeleteDetector",
        "config:StopConfigurationRecorder",
        "config:DeleteConfigurationRecorder",
        "securityhub:DisableSecurityHub",
        "securityhub:BatchDisableStandards",
      ] :
      contains(flatten([for s in jsondecode(aws_organizations_policy.scp["protect-baseline"].content).Statement : s.Action]), a)
    ])
    error_message = "protect-baseline must deny stopping or deleting CloudTrail, GuardDuty, Config and Security Hub."
  }
}

run "denies_root_user" {
  command = plan

  assert {
    condition = anytrue([
      for s in jsondecode(aws_organizations_policy.scp["deny-root-and-imdsv1"].content).Statement :
      s.Action == "*" && try(s.Condition.StringLike["aws:PrincipalArn"], []) == ["arn:aws:iam::*:root"]
    ])
    error_message = "Root user actions must be denied in member accounts."
  }
}

run "requires_imdsv2" {
  command = plan

  assert {
    condition = anytrue([
      for s in jsondecode(aws_organizations_policy.scp["deny-root-and-imdsv1"].content).Statement :
      s.Action == "ec2:RunInstances" && try(s.Condition.StringNotEquals["ec2:MetadataHttpTokens"], "") == "required"
    ])
    error_message = "RunInstances must be denied unless IMDSv2 (HttpTokens=required) is set."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_organizations_policy.scp["deny-root-and-imdsv1"].content).Statement :
      try(s.Condition.NumericLessThan["ec2:RoleDelivery"], "") == "2.0"
    ])
    error_message = "Credentials delivered via IMDSv1 must be denied."
  }
}

run "region_allowlist_uses_variable_and_spares_global_services" {
  command = plan

  assert {
    condition = (
      jsondecode(aws_organizations_policy.scp["region-allowlist"].content).Statement[0].Condition.StringNotEquals["aws:RequestedRegion"] ==
      ["eu-west-2", "eu-west-1"]
    )
    error_message = "Region allow-list must come from var.allowed_regions."
  }

  assert {
    condition = alltrue([
      for a in ["iam:*", "sts:*", "organizations:*", "support:*"] :
      contains(jsondecode(aws_organizations_policy.scp["region-allowlist"].content).Statement[0].NotAction, a)
    ])
    error_message = "Global services (IAM, STS, Organizations, Support) must be excluded from the region deny."
  }
}

run "rejects_exempting_a_user" {
  command = plan

  variables {
    exempt_principal_arns = ["arn:aws:iam::111111111111:user/alice"]
  }

  expect_failures = [var.exempt_principal_arns]
}

run "no_attachments_without_targets" {
  command = plan

  variables {
    target_ids = []
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.scp) == 0
    error_message = "With no targets, policies are created but not attached."
  }
}
