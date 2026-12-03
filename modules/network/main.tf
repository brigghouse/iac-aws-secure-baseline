data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.name
  partition  = data.aws_partition.current.partition

  # /16 -> four /18s: index 0,1 public, 2,3 private.
  public_subnets  = { for i, az in var.availability_zones : az => cidrsubnet(var.vpc_cidr, 2, i) }
  private_subnets = { for i, az in var.availability_zones : az => cidrsubnet(var.vpc_cidr, 2, i + 2) }

  flow_log_group_name = "/aws/vpc/${var.name_prefix}-flow-logs"
  flow_log_group_arn  = "arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:${local.flow_log_group_name}"

  # Linux and modern Windows ephemeral range. Starting at 32768 keeps SSH (22)
  # and RDP (3389) out of every internet-facing ingress rule.
  ephemeral_from = 32768
  ephemeral_to   = 65535
}

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = merge(var.tags, { Name = "${var.name_prefix}-vpc" })
}

# Adopting the default security group with empty rule lists removes every
# ingress and egress rule from it (CIS 5.4 / FSBP EC2.2). The empty lists are
# explicit so the plan shows exactly zero rules.
resource "aws_default_security_group" "this" {
  vpc_id  = aws_vpc.this.id
  ingress = []
  egress  = []
  tags    = merge(var.tags, { Name = "${var.name_prefix}-default-sg-locked" })
}

# ---------------------------------------------------------------------------
# Subnets and routing
# ---------------------------------------------------------------------------

resource "aws_subnet" "public" {
  for_each = local.public_subnets

  vpc_id                  = aws_vpc.this.id
  cidr_block              = each.value
  availability_zone       = each.key
  map_public_ip_on_launch = false
  tags                    = merge(var.tags, { Name = "${var.name_prefix}-public-${each.key}", Tier = "public" })
}

resource "aws_subnet" "private" {
  for_each = local.private_subnets

  vpc_id                  = aws_vpc.this.id
  cidr_block              = each.value
  availability_zone       = each.key
  map_public_ip_on_launch = false
  tags                    = merge(var.tags, { Name = "${var.name_prefix}-private-${each.key}", Tier = "private" })
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = merge(var.tags, { Name = "${var.name_prefix}-igw" })
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  tags   = merge(var.tags, { Name = "${var.name_prefix}-public-rt" })
}

resource "aws_route" "public_default" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route_table_association" "public" {
  for_each = aws_subnet.public

  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

# Private subnets have no route to the internet. A NAT gateway (about
# 35 USD/month each) or VPC endpoints would be added per workload.
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id
  # Explicitly empty: Terraform removes any route added outside code.
  route = []
  tags  = merge(var.tags, { Name = "${var.name_prefix}-private-rt" })
}

resource "aws_route_table_association" "private" {
  for_each = aws_subnet.private

  subnet_id      = each.value.id
  route_table_id = aws_route_table.private.id
}

# ---------------------------------------------------------------------------
# Network ACLs
# ---------------------------------------------------------------------------

# Every subnet gets an explicit NACL below, so the default NACL is left with
# no rules (implicit deny) as a safety net for any subnet created later.
resource "aws_default_network_acl" "this" {
  #checkov:skip=CKV2_AWS_1:The default NACL is intentionally attached to no subnet and has no rules (deny all).
  default_network_acl_id = aws_vpc.this.default_network_acl_id
  tags                   = merge(var.tags, { Name = "${var.name_prefix}-default-nacl-deny-all" })

  lifecycle {
    # Subnets that fall back to the default NACL would otherwise show drift.
    ignore_changes = [subnet_ids]
  }
}

resource "aws_network_acl" "public" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = [for s in aws_subnet.public : s.id]
  tags       = merge(var.tags, { Name = "${var.name_prefix}-public-nacl" })
}

resource "aws_network_acl" "private" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = [for s in aws_subnet.private : s.id]
  tags       = merge(var.tags, { Name = "${var.name_prefix}-private-nacl" })
}

locals {
  # Internet-facing rules for the public tier. TCP only.
  public_nacl_rules = {
    # HTTPS in from anywhere (e.g. a public load balancer).
    in_https = { egress = false, rule_number = 100, from = 443, to = 443 }
    # Return traffic for connections opened from inside the VPC.
    in_ephemeral = { egress = false, rule_number = 110, from = local.ephemeral_from, to = local.ephemeral_to }
    out_https    = { egress = true, rule_number = 100, from = 443, to = 443 }
    out_http     = { egress = true, rule_number = 110, from = 80, to = 80 }
    # Replies to internet clients go back to their ephemeral ports.
    out_ephemeral = { egress = true, rule_number = 120, from = 1024, to = 65535 }
  }

  # Traffic inside the VPC is allowed at the NACL layer and filtered by
  # security groups, which are stateful and per-workload.
  intra_vpc_nacl_rules = {
    public_in   = { nacl = "public", egress = false, rule_number = 200 }
    public_out  = { nacl = "public", egress = true, rule_number = 200 }
    private_in  = { nacl = "private", egress = false, rule_number = 100 }
    private_out = { nacl = "private", egress = true, rule_number = 100 }
  }

  nacl_ids = {
    public  = aws_network_acl.public.id
    private = aws_network_acl.private.id
  }
}

resource "aws_network_acl_rule" "public" {
  for_each = local.public_nacl_rules

  network_acl_id = aws_network_acl.public.id
  egress         = each.value.egress
  rule_number    = each.value.rule_number
  rule_action    = "allow"
  protocol       = "tcp"
  cidr_block     = "0.0.0.0/0"
  from_port      = each.value.from
  to_port        = each.value.to
}

#trivy:ignore:AVD-AWS-0102 Intra-VPC only (source/destination is the VPC CIDR); security groups do port-level filtering.
resource "aws_network_acl_rule" "intra_vpc" {
  #checkov:skip=CKV_AWS_352:Source is the VPC CIDR only, never the internet; east-west filtering is done by security groups.
  for_each = local.intra_vpc_nacl_rules

  network_acl_id = local.nacl_ids[each.value.nacl]
  egress         = each.value.egress
  rule_number    = each.value.rule_number
  rule_action    = "allow"
  protocol       = "-1"
  cidr_block     = var.vpc_cidr
  from_port      = 0
  to_port        = 0
}

# ---------------------------------------------------------------------------
# VPC flow logs
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "flow_logs" {
  name              = local.flow_log_group_name
  retention_in_days = var.flow_log_retention_days
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

resource "aws_iam_role" "flow_logs" {
  name = "${var.name_prefix}-vpc-flow-logs"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = local.account_id }
        ArnLike      = { "aws:SourceArn" = "arn:${local.partition}:ec2:${local.region}:${local.account_id}:vpc-flow-log/*" }
      }
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "flow_logs" {
  name = "write-flow-log-group"
  role = aws_iam_role.flow_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogStreams",
      ]
      Resource = ["${local.flow_log_group_arn}:*"]
    }]
  })
}

resource "aws_flow_log" "this" {
  vpc_id                   = aws_vpc.this.id
  traffic_type             = "ALL"
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.flow_logs.arn
  iam_role_arn             = aws_iam_role.flow_logs.arn
  max_aggregation_interval = 60
  tags                     = merge(var.tags, { Name = "${var.name_prefix}-vpc-flow-log" })
}
