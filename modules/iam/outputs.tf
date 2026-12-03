output "auditor_role_arn" {
  description = "ARN of the MFA-gated read-only auditor role."
  value       = aws_iam_role.auditor.arn
}

output "break_glass_role_arn" {
  description = "ARN of the MFA-gated break-glass administrator role."
  value       = aws_iam_role.break_glass.arn
}

output "break_glass_role_name" {
  description = "Name of the break-glass role (used to alert on its use)."
  value       = aws_iam_role.break_glass.name
}

output "access_analyzer_arn" {
  description = "ARN of the account-level IAM Access Analyzer."
  value       = aws_accessanalyzer_analyzer.this.arn
}
