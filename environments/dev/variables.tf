variable "region" {
  description = "AWS region to deploy the baseline into."
  type        = string
  default     = "eu-west-2"
}

variable "allowed_account_ids" {
  description = "AWS account IDs this configuration may run against. Leave empty only for offline validation."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for id in var.allowed_account_ids : can(regex("^[0-9]{12}$", id))])
    error_message = "Every entry in allowed_account_ids must be a 12-digit AWS account ID."
  }
}

variable "name_prefix" {
  description = "Prefix for every resource name."
  type        = string
  default     = "baseline-dev"
}

variable "vpc_cidr" {
  description = "CIDR block for the baseline VPC."
  type        = string
  default     = "10.20.0.0/16"
}

variable "availability_zones" {
  description = "Two availability zones in var.region. Defaults to the region's \"a\" and \"b\" zones."
  type        = list(string)
  default     = null
}

variable "alert_email" {
  description = "Optional e-mail address for security alerts (must confirm the SNS subscription)."
  type        = string
  default     = null
}

variable "break_glass_trusted_principal_arns" {
  description = "Named IAM principals allowed to assume the break-glass role."
  type        = list(string)
  default     = []
}

variable "auditor_trusted_principal_arns" {
  description = "IAM principals allowed to assume the auditor role."
  type        = list(string)
  default     = []
}

variable "owner" {
  description = "Value of the Owner tag."
  type        = string
  default     = "platform-security"
}
