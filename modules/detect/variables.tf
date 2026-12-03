variable "name_prefix" {
  description = "Prefix used for resource names."
  type        = string
}

variable "kms_key_arn" {
  description = "ARN of the KMS key used for the SNS topic and Config delivery."
  type        = string
}

variable "config_bucket_name" {
  description = "S3 bucket (from the logging module) that AWS Config delivers snapshots to."
  type        = string
}

variable "config_s3_key_prefix" {
  description = "Key prefix for AWS Config delivery; must match the logging module's bucket policy."
  type        = string
  default     = "config"
}

variable "cloudtrail_log_group_name" {
  description = "CloudWatch log group receiving the multi-region trail. CIS metric filters are created on it."
  type        = string
}

variable "break_glass_role_name" {
  description = "Name of the break-glass role; any AssumeRole call on it raises an alert."
  type        = string
}

variable "alert_email" {
  description = "Optional e-mail address subscribed to the alert topic. The address must confirm the subscription."
  type        = string
  default     = null

  validation {
    condition     = var.alert_email == null || can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be a valid e-mail address or null."
  }
}

variable "guardduty_alert_min_severity" {
  description = "Lowest GuardDuty severity forwarded to SNS. 7.0 = HIGH, 9.0 = CRITICAL."
  type        = number
  default     = 7

  validation {
    condition     = var.guardduty_alert_min_severity >= 1 && var.guardduty_alert_min_severity <= 10
    error_message = "guardduty_alert_min_severity must be between 1 and 10."
  }
}

variable "tags" {
  description = "Tags applied to every resource in the module."
  type        = map(string)
  default     = {}
}
