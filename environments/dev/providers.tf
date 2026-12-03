provider "aws" {
  region = var.region

  # Refuses to run against any account not listed: a guard against applying
  # the baseline with the wrong credentials.
  allowed_account_ids = length(var.allowed_account_ids) > 0 ? var.allowed_account_ids : null

  default_tags {
    tags = local.tags
  }
}
