variable "name_prefix" {
  description = "Prefix used for role and analyzer names."
  type        = string
}

variable "auditor_trusted_principal_arns" {
  description = "IAM principals allowed to assume the auditor role. Empty means any principal in this account that IAM policy permits."
  type        = list(string)
  default     = []
}

variable "break_glass_trusted_principal_arns" {
  description = "IAM principals allowed to assume the break-glass role. Should be a short, named list. Empty means the account root principal only."
  type        = list(string)
  default     = []
}

variable "auditor_max_mfa_age_seconds" {
  description = "Maximum age of the MFA authentication used to assume the auditor role."
  type        = number
  default     = 3600
}

variable "break_glass_max_mfa_age_seconds" {
  description = "Maximum age of the MFA authentication used to assume the break-glass role."
  type        = number
  default     = 900

  validation {
    condition     = var.break_glass_max_mfa_age_seconds <= 3600
    error_message = "Break-glass access must require an MFA authentication no older than one hour."
  }
}

variable "tags" {
  description = "Tags applied to every resource in the module."
  type        = map(string)
  default     = {}
}
