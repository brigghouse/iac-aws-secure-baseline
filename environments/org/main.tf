# Service control policies for an AWS Organizations deployment of the
# baseline. SCPs never grant access; they cap what IAM in member accounts can
# do. AWS limits a target to 5 attached SCPs including the default
# FullAWSAccess, and each policy to 5,120 characters, so related denies are
# grouped into three documents. tests/scp.tftest.hcl checks both limits.

locals {
  exempt = { ArnNotLike = { "aws:PrincipalARN" = var.exempt_principal_arns } }

  # 1. Keep accounts in the org and keep the baseline's detective controls on.
  protect_baseline = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "DenyLeavingOrganization"
        Effect   = "Deny"
        Action   = ["organizations:LeaveOrganization"]
        Resource = "*"
      },
      {
        Sid    = "DenyCloudTrailTampering"
        Effect = "Deny"
        Action = [
          "cloudtrail:DeleteTrail",
          "cloudtrail:StopLogging",
          "cloudtrail:UpdateTrail",
          "cloudtrail:PutEventSelectors",
        ]
        Resource  = "*"
        Condition = local.exempt
      },
      {
        Sid    = "DenyGuardDutyTampering"
        Effect = "Deny"
        Action = [
          "guardduty:DeleteDetector",
          "guardduty:UpdateDetector",
          "guardduty:DisassociateFromAdministratorAccount",
          "guardduty:DisassociateFromMasterAccount",
          "guardduty:DeleteMembers",
          "guardduty:StopMonitoringMembers",
        ]
        Resource  = "*"
        Condition = local.exempt
      },
      {
        Sid    = "DenyConfigTampering"
        Effect = "Deny"
        Action = [
          "config:DeleteConfigurationRecorder",
          "config:StopConfigurationRecorder",
          "config:DeleteDeliveryChannel",
          "config:DeleteConfigRule",
        ]
        Resource  = "*"
        Condition = local.exempt
      },
      {
        Sid    = "DenySecurityHubTampering"
        Effect = "Deny"
        Action = [
          "securityhub:DisableSecurityHub",
          "securityhub:BatchDisableStandards",
          "securityhub:DisassociateFromAdministratorAccount",
          "securityhub:DisassociateFromMasterAccount",
          "securityhub:DeleteMembers",
        ]
        Resource  = "*"
        Condition = local.exempt
      },
    ]
  }

  # 2. No root user activity in member accounts, and EC2 must use IMDSv2.
  deny_root_and_imdsv1 = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyRootUser"
        Effect    = "Deny"
        Action    = "*"
        Resource  = "*"
        Condition = { StringLike = { "aws:PrincipalArn" = ["arn:aws:iam::*:root"] } }
      },
      {
        Sid       = "RequireImdsV2OnLaunch"
        Effect    = "Deny"
        Action    = "ec2:RunInstances"
        Resource  = "arn:aws:ec2:*:*:instance/*"
        Condition = { StringNotEquals = { "ec2:MetadataHttpTokens" = "required" } }
      },
      {
        Sid       = "LimitImdsHopCount"
        Effect    = "Deny"
        Action    = "ec2:RunInstances"
        Resource  = "arn:aws:ec2:*:*:instance/*"
        Condition = { NumericGreaterThan = { "ec2:MetadataHttpPutResponseHopLimit" = "2" } }
      },
      {
        Sid       = "DenyImdsV1Credentials"
        Effect    = "Deny"
        Action    = "*"
        Resource  = "*"
        Condition = { NumericLessThan = { "ec2:RoleDelivery" = "2.0" } }
      },
      {
        Sid       = "DenyMetadataOptionChanges"
        Effect    = "Deny"
        Action    = "ec2:ModifyInstanceMetadataOptions"
        Resource  = "*"
        Condition = local.exempt
      },
    ]
  }

  # 3. Region allow-list. Global services are excluded via NotAction, based
  # on the example in the AWS Organizations user guide.
  global_service_actions = [
    "account:*",
    "acm:*",
    "budgets:*",
    "ce:*",
    "cloudfront:*",
    "globalaccelerator:*",
    "health:*",
    "iam:*",
    "kms:*",
    "organizations:*",
    "pricing:*",
    "route53:*",
    "route53domains:*",
    "s3:GetAccountPublic*",
    "s3:ListAllMyBuckets",
    "s3:PutAccountPublic*",
    "shield:*",
    "sts:*",
    "support:*",
    "trustedadvisor:*",
    "waf:*",
    "wafv2:*",
  ]

  region_allowlist = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyOutsideAllowedRegions"
        Effect    = "Deny"
        NotAction = local.global_service_actions
        Resource  = "*"
        Condition = {
          StringNotEquals = { "aws:RequestedRegion" = var.allowed_regions }
          ArnNotLike      = { "aws:PrincipalARN" = var.exempt_principal_arns }
        }
      },
    ]
  }

  scps = {
    protect-baseline = {
      description = "Deny leaving the organization and disabling CloudTrail, GuardDuty, Config or Security Hub."
      document    = local.protect_baseline
    }
    deny-root-and-imdsv1 = {
      description = "Deny root user actions and require IMDSv2 on EC2."
      document    = local.deny_root_and_imdsv1
    }
    region-allowlist = {
      description = "Deny regional services outside the approved regions."
      document    = local.region_allowlist
    }
  }

  attachments = {
    for pair in setproduct(keys(local.scps), var.target_ids) :
    "${pair[0]}/${pair[1]}" => { policy = pair[0], target = pair[1] }
  }
}

resource "aws_organizations_policy" "scp" {
  for_each = local.scps

  name        = each.key
  description = each.value.description
  type        = "SERVICE_CONTROL_POLICY"
  content     = jsonencode(each.value.document)
}

resource "aws_organizations_policy_attachment" "scp" {
  for_each = local.attachments

  policy_id = aws_organizations_policy.scp[each.value.policy].id
  target_id = each.value.target
}
