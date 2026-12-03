# Must run with credentials for the Organizations management account (or a
# delegated administrator for Organizations policies).
provider "aws" {
  region              = var.region
  allowed_account_ids = length(var.management_account_id) > 0 ? [var.management_account_id] : null

  default_tags {
    tags = {
      Project   = "iac-aws-secure-baseline"
      Scope     = "organization"
      ManagedBy = "terraform"
    }
  }
}
