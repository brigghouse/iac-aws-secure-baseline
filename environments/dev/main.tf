locals {
  tags = {
    Project     = "iac-aws-secure-baseline"
    Environment = "dev"
    Owner       = var.owner
    ManagedBy   = "terraform"
  }

  availability_zones = coalesce(var.availability_zones, ["${var.region}a", "${var.region}b"])
}

module "kms" {
  source      = "../../modules/kms"
  name_prefix = var.name_prefix
  tags        = local.tags
}

module "logging" {
  source      = "../../modules/logging"
  name_prefix = var.name_prefix
  kms_key_arn = module.kms.key_arn
  tags        = local.tags
}

module "network" {
  source             = "../../modules/network"
  name_prefix        = var.name_prefix
  vpc_cidr           = var.vpc_cidr
  availability_zones = local.availability_zones
  kms_key_arn        = module.kms.key_arn
  tags               = local.tags
}

module "iam" {
  source                             = "../../modules/iam"
  name_prefix                        = var.name_prefix
  auditor_trusted_principal_arns     = var.auditor_trusted_principal_arns
  break_glass_trusted_principal_arns = var.break_glass_trusted_principal_arns
  tags                               = local.tags
}

module "detect" {
  source                    = "../../modules/detect"
  name_prefix               = var.name_prefix
  kms_key_arn               = module.kms.key_arn
  config_bucket_name        = module.logging.trail_bucket_name
  config_s3_key_prefix      = module.logging.config_s3_key_prefix
  cloudtrail_log_group_name = module.logging.cloudwatch_log_group_name
  break_glass_role_name     = module.iam.break_glass_role_name
  alert_email               = var.alert_email
  tags                      = local.tags
}
