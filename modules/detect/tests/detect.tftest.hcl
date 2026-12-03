mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_region" {
    defaults = { name = "eu-west-2" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

variables {
  name_prefix               = "baseline-test"
  kms_key_arn               = "arn:aws:kms:eu-west-2:111111111111:key/00000000-0000-0000-0000-000000000000"
  config_bucket_name        = "baseline-test-trail-111111111111-eu-west-2"
  cloudtrail_log_group_name = "/aws/cloudtrail/baseline-test-trail"
  break_glass_role_name     = "baseline-test-break-glass"
}

run "guardduty_enabled" {
  command = plan

  assert {
    condition     = aws_guardduty_detector.this.enable == true
    error_message = "GuardDuty detector must be enabled (FSBP GuardDuty.1)."
  }

  assert {
    condition     = alltrue([for f in aws_guardduty_detector_feature.this : f.status == "ENABLED"])
    error_message = "GuardDuty S3 and EBS malware protection features must be enabled."
  }
}

run "security_hub_subscribes_to_cis_and_fsbp" {
  command = plan

  assert {
    condition     = aws_securityhub_account.this.enable_default_standards == false
    error_message = "Standards are managed explicitly, not via the console default."
  }

  assert {
    condition = (
      endswith(aws_securityhub_standards_subscription.this["cis_v3"].standards_arn, "standards/cis-aws-foundations-benchmark/v/3.0.0") &&
      endswith(aws_securityhub_standards_subscription.this["aws_fsbp"].standards_arn, "standards/aws-foundational-security-best-practices/v/1.0.0")
    )
    error_message = "Security Hub must subscribe to CIS AWS Foundations v3.0.0 and AWS FSBP v1.0.0."
  }
}

run "config_records_everything" {
  command = plan

  assert {
    condition = (
      aws_config_configuration_recorder.this.recording_group[0].all_supported &&
      aws_config_configuration_recorder.this.recording_group[0].include_global_resource_types
    )
    error_message = "AWS Config must record all supported resources including global IAM resources (CIS 3.3 / FSBP Config.1)."
  }

  assert {
    condition     = aws_config_configuration_recorder_status.this.is_enabled
    error_message = "The Config recorder must be switched on."
  }

  assert {
    condition     = aws_config_delivery_channel.this.s3_kms_key_arn == var.kms_key_arn
    error_message = "Config snapshots must be KMS-encrypted."
  }

  assert {
    condition     = length(aws_config_config_rule.managed) >= 10
    error_message = "Expected the managed Config rule set to be deployed."
  }
}

run "guardduty_high_and_critical_routed_to_encrypted_sns" {
  command = plan

  assert {
    condition     = aws_sns_topic.alerts.kms_master_key_id == var.kms_key_arn
    error_message = "Alert topic must be KMS-encrypted."
  }

  assert {
    condition = jsondecode(aws_cloudwatch_event_rule.this["guardduty-high-critical"].event_pattern) == {
      source        = ["aws.guardduty"]
      "detail-type" = ["GuardDuty Finding"]
      detail        = { severity = [{ numeric = [">=", 7] }] }
    }
    error_message = "GuardDuty rule must match findings with severity >= 7 (HIGH and CRITICAL)."
  }

  assert {
    condition     = length(aws_cloudwatch_event_target.sns) == length(aws_cloudwatch_event_rule.this)
    error_message = "Every EventBridge rule must have an SNS target."
  }
}

run "root_and_no_mfa_signins_alert" {
  command = plan

  assert {
    condition = (
      jsondecode(aws_cloudwatch_event_rule.this["root-console-signin"].event_pattern).detail.userIdentity.type == ["Root"] &&
      jsondecode(aws_cloudwatch_event_rule.this["console-signin-without-mfa"].event_pattern).detail.additionalEventData.MFAUsed == ["No"]
    )
    error_message = "EventBridge rules for root sign-in and sign-in without MFA must exist."
  }

  assert {
    condition = (
      strcontains(aws_cloudwatch_log_metric_filter.cis["root-account-usage"].pattern, "$.userIdentity.type = \"Root\"") &&
      strcontains(aws_cloudwatch_log_metric_filter.cis["console-signin-without-mfa"].pattern, "$.additionalEventData.MFAUsed != \"Yes\"")
    )
    error_message = "CIS 4.2 and 4.3 metric filters must be present on the trail log group."
  }

  assert {
    condition     = alltrue([for f in aws_cloudwatch_log_metric_filter.cis : f.log_group_name == var.cloudtrail_log_group_name])
    error_message = "Metric filters must watch the CloudTrail log group."
  }

  assert {
    condition     = alltrue([for a in aws_cloudwatch_metric_alarm.cis : length(a.alarm_actions) == 1 && a.threshold == 1])
    error_message = "Every CIS alarm must fire on the first matching event and notify SNS."
  }
}

run "break_glass_use_alerts" {
  command = plan

  assert {
    condition = (
      jsondecode(aws_cloudwatch_event_rule.this["break-glass-assumed"].event_pattern).detail.requestParameters.roleArn ==
      ["arn:aws:iam::111111111111:role/baseline-test-break-glass"]
    )
    error_message = "Assuming the break-glass role must raise an alert."
  }
}

run "rejects_bad_email" {
  command = plan

  variables {
    alert_email = "not-an-email"
  }

  expect_failures = [var.alert_email]
}
