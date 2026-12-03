output "trail_arn" {
  description = "ARN of the multi-region CloudTrail trail."
  value       = aws_cloudtrail.this.arn
}

output "trail_bucket_name" {
  description = "Name of the bucket holding CloudTrail logs and AWS Config snapshots."
  value       = aws_s3_bucket.trail.id
}

output "trail_bucket_arn" {
  description = "ARN of the CloudTrail log bucket."
  value       = aws_s3_bucket.trail.arn
}

output "config_s3_key_prefix" {
  description = "Prefix that AWS Config must use when delivering into the log bucket."
  value       = var.config_s3_key_prefix
}

output "cloudwatch_log_group_name" {
  description = "CloudWatch log group receiving CloudTrail events."
  value       = aws_cloudwatch_log_group.trail.name
}
