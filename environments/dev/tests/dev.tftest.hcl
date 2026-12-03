# End-to-end plan of the composed baseline against a mocked AWS provider.
# Proves the modules wire together (outputs feed the right inputs) without
# needing credentials.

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
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:eu-west-2:111111111111:key/00000000-0000-0000-0000-000000000000" }
  }
}

variables {
  allowed_account_ids = ["111111111111"]
}

run "baseline_composes" {
  command = plan

  assert {
    condition     = module.logging.config_s3_key_prefix == "config"
    error_message = "Config must deliver to the prefix the bucket policy allows."
  }

  assert {
    condition     = module.detect.security_hub_standards.cis_v3 == "arn:aws:securityhub:eu-west-2::standards/cis-aws-foundations-benchmark/v/3.0.0"
    error_message = "Security Hub CIS standard ARN must be built for the deployment region."
  }

  assert {
    condition     = length(module.detect.config_rule_names) >= 10
    error_message = "Config rules must be planned in the composed environment."
  }
}

run "availability_zones_follow_region" {
  command = plan

  variables {
    region = "eu-west-1"
  }

  assert {
    condition     = keys(module.network.private_subnet_ids) == ["eu-west-1a", "eu-west-1b"]
    error_message = "Default availability zones must be derived from var.region."
  }
}

run "rejects_malformed_account_id" {
  command = plan

  variables {
    allowed_account_ids = ["12345"]
  }

  expect_failures = [var.allowed_account_ids]
}
