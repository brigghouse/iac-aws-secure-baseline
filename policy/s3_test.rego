package terraform.s3_test

import data.terraform.s3
import rego.v1

# A plan with one bucket "data" and, optionally, an SSE configuration that
# references it with the given algorithm.
plan(bucket_name, sse_alg) := {
	"resource_changes": array.concat(
		[{"address": sprintf("aws_s3_bucket.%s", [bucket_name]), "type": "aws_s3_bucket", "name": bucket_name, "change": {"actions": ["create"], "after": {}}}],
		sse_changes(sse_alg),
	),
	"configuration": {"root_module": {"resources": [{
		"address": "aws_s3_bucket_server_side_encryption_configuration.this",
		"expressions": {"bucket": {"references": [sprintf("aws_s3_bucket.%s.id", [bucket_name]), sprintf("aws_s3_bucket.%s", [bucket_name])]}},
	}]}},
}

sse_changes(null) := []

sse_changes(alg) := [{
	"address": "aws_s3_bucket_server_side_encryption_configuration.this",
	"type": "aws_s3_bucket_server_side_encryption_configuration",
	"name": "this",
	"change": {"actions": ["create"], "after": {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": alg}]}]}},
}] if alg != null

test_kms_bucket_passes if {
	count(s3.deny) == 0 with input as plan("data", "aws:kms")
}

test_dsse_kms_bucket_passes if {
	count(s3.deny) == 0 with input as plan("data", "aws:kms:dsse")
}

test_sse_s3_bucket_denied if {
	count(s3.deny) == 1 with input as plan("data", "AES256")
}

test_bucket_without_sse_config_denied if {
	count(s3.deny) == 1 with input as plan("data", null)
}

test_exempt_bucket_with_sse_s3_passes if {
	count(s3.deny) == 0 with input as plan("access_logs", "AES256")
}

test_exempt_bucket_without_any_encryption_denied if {
	count(s3.deny) == 1 with input as plan("access_logs", null)
}

test_sse_config_for_other_bucket_does_not_count if {
	p := plan("data", "aws:kms")
	other := object.union(p, {"configuration": {"root_module": {"resources": [{
		"address": "aws_s3_bucket_server_side_encryption_configuration.this",
		"expressions": {"bucket": {"references": ["aws_s3_bucket.other.id", "aws_s3_bucket.other"]}},
	}]}}})
	count(s3.deny) == 1 with input as other
}

test_bucket_name_prefix_is_not_a_match if {
	# An SSE configuration for "data_archive" must not count for "data".
	p := plan("data", "aws:kms")
	other := object.union(p, {"configuration": {"root_module": {"resources": [{
		"address": "aws_s3_bucket_server_side_encryption_configuration.this",
		"expressions": {"bucket": {"references": ["aws_s3_bucket.data_archive.id", "aws_s3_bucket.data_archive"]}},
	}]}}})
	count(s3.deny) == 1 with input as other
}
