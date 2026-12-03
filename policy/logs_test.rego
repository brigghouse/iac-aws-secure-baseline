package terraform.logs_test

import data.terraform.logs
import rego.v1

group(after, after_unknown) := {"resource_changes": [{
	"address": "aws_cloudwatch_log_group.g",
	"type": "aws_cloudwatch_log_group",
	"name": "g",
	"change": {"actions": ["create"], "after": after, "after_unknown": after_unknown},
}]}

test_kms_known_and_one_year_passes if {
	count(logs.deny) == 0 with input as group({"kms_key_id": "arn:aws:kms:eu-west-2:111111111111:key/abc", "retention_in_days": 365}, {})
}

test_kms_from_module_output_passes if {
	count(logs.deny) == 0 with input as group({"retention_in_days": 731}, {"kms_key_id": true})
}

test_missing_kms_denied if {
	some msg in logs.deny with input as group({"retention_in_days": 365}, {})
	contains(msg, "not encrypted")
}

test_short_retention_denied if {
	some msg in logs.deny with input as group({"kms_key_id": "arn:aws:kms:eu-west-2:111111111111:key/abc", "retention_in_days": 30}, {})
	contains(msg, "30 days")
}

test_never_expire_denied if {
	count(logs.deny) == 1 with input as group({"kms_key_id": "arn:aws:kms:eu-west-2:111111111111:key/abc", "retention_in_days": 0}, {})
}

test_no_kms_and_no_retention_gives_two_findings if {
	count(logs.deny) == 2 with input as group({}, {})
}
