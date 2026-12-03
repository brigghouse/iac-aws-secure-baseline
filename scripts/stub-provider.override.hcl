# Copied into an environment as zz_stub_override.tf by scripts/plan-json.sh.
# Points the AWS provider at the local STS stub and turns off every other
# call made while configuring the provider. Never used for a real deployment.
provider "aws" {
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true

  endpoints {
    sts = "http://127.0.0.1:8099"
  }
}
