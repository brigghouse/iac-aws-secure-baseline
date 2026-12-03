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
  name_prefix        = "baseline-test"
  vpc_cidr           = "10.20.0.0/16"
  availability_zones = ["eu-west-2a", "eu-west-2b"]
  kms_key_arn        = "arn:aws:kms:eu-west-2:111111111111:key/00000000-0000-0000-0000-000000000000"
}

run "default_security_group_has_no_rules" {
  command = plan

  assert {
    condition     = length(aws_default_security_group.this.ingress) == 0
    error_message = "Default security group must have no ingress rules (CIS 5.4 / FSBP EC2.2)."
  }

  assert {
    condition     = length(aws_default_security_group.this.egress) == 0
    error_message = "Default security group must have no egress rules (CIS 5.4 / FSBP EC2.2)."
  }
}

run "subnets_span_two_azs_and_do_not_auto_assign_public_ips" {
  command = plan

  assert {
    condition     = length(aws_subnet.public) == 2 && length(aws_subnet.private) == 2
    error_message = "Expected two public and two private subnets."
  }

  assert {
    condition     = length(distinct([for s in aws_subnet.private : s.availability_zone])) == 2
    error_message = "Private subnets must be in two different availability zones."
  }

  assert {
    condition = alltrue([
      for s in concat(values(aws_subnet.public), values(aws_subnet.private)) :
      s.map_public_ip_on_launch == false
    ])
    error_message = "No subnet may auto-assign public IPs (FSBP EC2.15)."
  }

  assert {
    condition     = aws_subnet.private["eu-west-2a"].cidr_block == "10.20.128.0/18"
    error_message = "Private subnet CIDR layout changed unexpectedly."
  }
}

run "private_subnets_have_no_internet_route" {
  command = plan

  assert {
    condition     = length(aws_route_table.private.route) == 0
    error_message = "Private route table must not contain inline routes."
  }
}

run "nacls_never_expose_ssh_or_rdp_to_the_internet" {
  command = plan

  assert {
    condition = alltrue([
      for r in aws_network_acl_rule.public :
      r.egress || r.cidr_block != "0.0.0.0/0" || (
        !(r.from_port <= 22 && r.to_port >= 22) && !(r.from_port <= 3389 && r.to_port >= 3389)
      )
    ])
    error_message = "No public NACL ingress rule from 0.0.0.0/0 may cover port 22 or 3389 (CIS 5.1 / FSBP EC2.21)."
  }

  assert {
    condition = alltrue([
      for r in aws_network_acl_rule.intra_vpc : r.cidr_block == var.vpc_cidr
    ])
    error_message = "All-protocol NACL rules must be limited to the VPC CIDR."
  }

  assert {
    condition     = length(aws_network_acl_rule.intra_vpc) == 4
    error_message = "Expected one inbound and one outbound intra-VPC rule per NACL, and nothing else that allows all protocols."
  }
}

run "flow_logs_capture_all_traffic_to_encrypted_group" {
  command = plan

  assert {
    condition     = aws_flow_log.this.traffic_type == "ALL"
    error_message = "VPC flow logs must capture ALL traffic (CIS 3.7 / FSBP EC2.6)."
  }

  assert {
    condition     = aws_cloudwatch_log_group.flow_logs.kms_key_id == var.kms_key_arn
    error_message = "Flow log group must be KMS-encrypted."
  }
}

run "rejects_three_azs" {
  command = plan

  variables {
    availability_zones = ["eu-west-2a", "eu-west-2b", "eu-west-2c"]
  }

  expect_failures = [var.availability_zones]
}
