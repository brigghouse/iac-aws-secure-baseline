output "alert_topic_arn" {
  description = "ARN of the KMS-encrypted SNS topic that receives all security alerts."
  value       = aws_sns_topic.alerts.arn
}

output "guardduty_detector_id" {
  description = "ID of the GuardDuty detector in this region."
  value       = aws_guardduty_detector.this.id
}

output "security_hub_standards" {
  description = "Security Hub standards subscribed to."
  value       = local.security_hub_standards
}

output "config_rule_names" {
  description = "Names of the AWS Config managed rules created."
  value       = [for r in aws_config_config_rule.managed : r.name]
}

output "event_rule_names" {
  description = "Names of the EventBridge rules that route to the alert topic."
  value       = [for r in aws_cloudwatch_event_rule.this : r.name]
}
