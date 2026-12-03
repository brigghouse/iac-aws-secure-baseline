config {
  call_module_type = "local"
}

plugin "terraform" {
  enabled = true
  preset  = "all"
}

plugin "aws" {
  enabled = true
  version = "0.50.0"
  source  = "github.com/terraform-linters/tflint-ruleset-aws"
}

# Every module ships its own outputs and variables; this rule wants a
# standard module layout with a README per module, which the root README
# covers instead.
rule "terraform_standard_module_structure" {
  enabled = false
}
