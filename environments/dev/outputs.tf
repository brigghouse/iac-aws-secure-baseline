output "kms_key_arn" {
  description = "Baseline KMS key."
  value       = module.kms.key_arn
}

output "trail_arn" {
  description = "Multi-region CloudTrail trail."
  value       = module.logging.trail_arn
}

output "log_bucket_name" {
  description = "Bucket holding CloudTrail logs and AWS Config snapshots."
  value       = module.logging.trail_bucket_name
}

output "vpc_id" {
  description = "Baseline VPC."
  value       = module.network.vpc_id
}

output "auditor_role_arn" {
  description = "MFA-gated read-only auditor role."
  value       = module.iam.auditor_role_arn
}

output "break_glass_role_arn" {
  description = "MFA-gated break-glass role."
  value       = module.iam.break_glass_role_arn
}

output "alert_topic_arn" {
  description = "SNS topic receiving all security alerts."
  value       = module.detect.alert_topic_arn
}
