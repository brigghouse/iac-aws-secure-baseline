variable "name_prefix" {
  description = "Prefix used for resource names, e.g. \"baseline-dev\". Kept short so S3 bucket names stay under 63 characters."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,18}[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must be 3-20 characters of lowercase letters, digits and hyphens."
  }
}

variable "kms_key_arn" {
  description = "ARN of the customer managed KMS key used for the trail, bucket and log group."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:kms:", var.kms_key_arn))
    error_message = "kms_key_arn must be a KMS key ARN."
  }
}

variable "log_retention_days" {
  description = "Retention for the CloudTrail CloudWatch log group. Must be a value CloudWatch Logs accepts and at least 365."
  type        = number
  default     = 365

  validation {
    condition     = contains([365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days must be a CloudWatch Logs retention value of at least 365."
  }
}

variable "glacier_transition_days" {
  description = "Days before trail objects move to S3 Glacier Flexible Retrieval."
  type        = number
  default     = 90
}

variable "object_expiration_days" {
  description = "Days before trail objects are deleted. Default is roughly seven years."
  type        = number
  default     = 2557

  validation {
    condition     = var.object_expiration_days >= 365
    error_message = "object_expiration_days must be at least 365 (CIS asks for at least one year of audit logs)."
  }
}

variable "config_s3_key_prefix" {
  description = "Prefix under which AWS Config delivers snapshots into the log bucket."
  type        = string
  default     = "config"
}

variable "tags" {
  description = "Tags applied to every resource in the module."
  type        = map(string)
  default     = {}
}
