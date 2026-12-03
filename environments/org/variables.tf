variable "region" {
  description = "Region for the provider. Organizations is a global service; this only sets the API endpoint region."
  type        = string
  default     = "eu-west-2"
}

variable "management_account_id" {
  description = "ID of the Organizations management account. Leave empty only for offline validation."
  type        = string
  default     = ""

  validation {
    condition     = var.management_account_id == "" || can(regex("^[0-9]{12}$", var.management_account_id))
    error_message = "management_account_id must be empty or a 12-digit AWS account ID."
  }
}

variable "target_ids" {
  description = "OU IDs (ou-...) or account IDs the SCPs are attached to. Never attach to the root until tested on a sandbox OU."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for t in var.target_ids : can(regex("^(ou-[0-9a-z]{4,32}-[0-9a-z]{8,32}|[0-9]{12})$", t))])
    error_message = "target_ids must be OU IDs (ou-xxxx-xxxxxxxx) or 12-digit account IDs."
  }
}

variable "allowed_regions" {
  description = "Regions in which regional services may be used."
  type        = list(string)
  default     = ["eu-west-2", "eu-west-1"]

  validation {
    condition     = length(var.allowed_regions) > 0 && alltrue([for r in var.allowed_regions : can(regex("^[a-z]{2}(-gov)?-[a-z]+-[0-9]$", r))])
    error_message = "allowed_regions must be a non-empty list of region names such as eu-west-2."
  }
}

variable "exempt_principal_arns" {
  description = "Principal ARN patterns exempt from the guardrails (the pipeline role that manages the baseline). Wildcards allowed for the account ID."
  type        = list(string)
  default     = ["arn:aws:iam::*:role/OrganizationAccountAccessRole"]

  validation {
    condition     = length(var.exempt_principal_arns) > 0 && alltrue([for a in var.exempt_principal_arns : can(regex("^arn:aws[a-z-]*:iam::(\\*|[0-9]{12}):role/", a))])
    error_message = "exempt_principal_arns must be IAM role ARNs; exempting users or root defeats the purpose."
  }
}
