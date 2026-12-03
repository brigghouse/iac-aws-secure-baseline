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
  name_prefix = "baseline-test"
  kms_key_arn = "arn:aws:kms:eu-west-2:111111111111:key/00000000-0000-0000-0000-000000000000"
}

run "trail_is_multi_region_validated_and_encrypted" {
  command = plan

  assert {
    condition     = aws_cloudtrail.this.is_multi_region_trail == true
    error_message = "CloudTrail must be multi-region (CIS 3.1 / FSBP CloudTrail.1)."
  }

  assert {
    condition     = aws_cloudtrail.this.enable_log_file_validation == true
    error_message = "CloudTrail log file validation must be on (CIS 3.2 / FSBP CloudTrail.4)."
  }

  assert {
    condition     = aws_cloudtrail.this.kms_key_id == var.kms_key_arn
    error_message = "CloudTrail must encrypt with the customer managed key (CIS 3.5 / FSBP CloudTrail.2)."
  }

  assert {
    condition     = aws_cloudtrail.this.include_global_service_events == true
    error_message = "Global service events (IAM, STS) must be captured."
  }

  assert {
    condition     = aws_cloudtrail.this.cloud_watch_logs_group_arn == "arn:aws:logs:eu-west-2:111111111111:log-group:/aws/cloudtrail/baseline-test-trail:*"
    error_message = "CloudTrail must deliver to its CloudWatch log group (FSBP CloudTrail.5); the CIS metric filters depend on it."
  }

  assert {
    condition     = aws_cloudwatch_log_group.trail.name == "/aws/cloudtrail/baseline-test-trail"
    error_message = "Log group name must match the ARN the trail delivers to."
  }
}

run "trail_bucket_public_access_fully_blocked" {
  command = plan

  assert {
    condition = alltrue([
      aws_s3_account_public_access_block.this.block_public_acls,
      aws_s3_account_public_access_block.this.block_public_policy,
      aws_s3_account_public_access_block.this.ignore_public_acls,
      aws_s3_account_public_access_block.this.restrict_public_buckets,
    ])
    error_message = "Account-level S3 public access block must be fully on (CIS 2.1.4 / FSBP S3.1)."
  }

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.trail.block_public_acls,
      aws_s3_bucket_public_access_block.trail.block_public_policy,
      aws_s3_bucket_public_access_block.trail.ignore_public_acls,
      aws_s3_bucket_public_access_block.trail.restrict_public_buckets,
    ])
    error_message = "All four S3 public access block settings must be true on the trail bucket."
  }

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.access_logs.block_public_acls,
      aws_s3_bucket_public_access_block.access_logs.block_public_policy,
      aws_s3_bucket_public_access_block.access_logs.ignore_public_acls,
      aws_s3_bucket_public_access_block.access_logs.restrict_public_buckets,
    ])
    error_message = "All four S3 public access block settings must be true on the access log bucket."
  }
}

run "trail_bucket_versioned_and_kms_encrypted" {
  command = plan

  assert {
    condition     = aws_s3_bucket_versioning.trail.versioning_configuration[0].status == "Enabled"
    error_message = "Trail bucket versioning must be enabled."
  }

  assert {
    condition = alltrue([
      for r in aws_s3_bucket_server_side_encryption_configuration.trail.rule :
      alltrue([
        for d in r.apply_server_side_encryption_by_default :
        d.sse_algorithm == "aws:kms" && d.kms_master_key_id == var.kms_key_arn
      ])
    ])
    error_message = "Trail bucket must use SSE-KMS with the baseline key."
  }
}

run "trail_bucket_policy_denies_non_tls" {
  command = plan

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.trail.policy).Statement :
      s.Effect == "Deny" && s.Action == "s3:*" && s.Condition.Bool["aws:SecureTransport"] == "false"
    ])
    error_message = "Trail bucket policy must deny any request made without TLS (FSBP S3.5)."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_s3_bucket_policy.trail.policy).Statement :
      s.Effect == "Deny" || can(s.Condition)
    ])
    error_message = "Every Allow statement in the trail bucket policy must carry a condition (SourceArn/SourceAccount)."
  }
}

run "lifecycle_archives_to_glacier" {
  command = plan

  assert {
    condition = anytrue([
      for r in aws_s3_bucket_lifecycle_configuration.trail.rule :
      r.status == "Enabled" && anytrue([for t in r.transition : t.storage_class == "GLACIER"])
    ])
    error_message = "Trail objects must transition to Glacier."
  }
}

run "log_group_encrypted_with_one_year_retention" {
  command = plan

  assert {
    condition     = aws_cloudwatch_log_group.trail.kms_key_id == var.kms_key_arn
    error_message = "CloudTrail log group must be KMS-encrypted."
  }

  assert {
    condition     = aws_cloudwatch_log_group.trail.retention_in_days >= 365
    error_message = "CloudTrail log group must keep at least one year of events."
  }
}

run "rejects_short_retention" {
  command = plan

  variables {
    log_retention_days = 30
  }

  expect_failures = [var.log_retention_days]
}
