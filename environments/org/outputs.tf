output "scp_ids" {
  description = "IDs of the service control policies, keyed by name."
  value       = { for k, p in aws_organizations_policy.scp : k => p.id }
}
