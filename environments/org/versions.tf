terraform {
  required_version = ">= 1.7.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }

  # State is deliberately not configured here so the repository can be
  # validated and tested with no AWS account. For a real deployment add an S3
  # backend with native locking (Terraform >= 1.10), for example:
  #
  # backend "s3" {
  #   bucket       = "<state-bucket>"
  #   key          = "security-baseline/org.tfstate"
  #   region       = "eu-west-2"
  #   encrypt      = true
  #   use_lockfile = true
  # }
}
