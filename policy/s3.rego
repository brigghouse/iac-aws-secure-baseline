# METADATA
# title: Every S3 bucket is encrypted with KMS
# description: >-
#   Each aws_s3_bucket must be the target of an
#   aws_s3_bucket_server_side_encryption_configuration that uses aws:kms or
#   aws:kms:dsse. A bucket that technically cannot use KMS must be listed in
#   `exceptions` with a reason, and must still use SSE-S3.
package terraform.s3

import data.lib.tfplan
import rego.v1

kms_algorithms := {"aws:kms", "aws:kms:dsse"}

# Resource address (without module path) -> reason.
exceptions := {"aws_s3_bucket.access_logs": "S3 server access logging delivers only to SSE-S3 buckets"}

# Algorithms applied to the bucket a given bucket resource address refers to.
algorithms_for(module_address, bucket_addr) := {alg |
	some sse in tfplan.resources("aws_s3_bucket_server_side_encryption_configuration")
	object.get(sse, "module_address", "") == module_address
	some ref in tfplan.references(sse, "bucket")
	refers_to(ref, bucket_addr)
	some rule in sse.change.after.rule
	some d in rule.apply_server_side_encryption_by_default
	alg := d.sse_algorithm
}

refers_to(ref, addr) if ref == addr

refers_to(ref, addr) if startswith(ref, concat("", [addr, "."]))

refers_to(ref, addr) if startswith(ref, concat("", [addr, "["]))

deny contains msg if {
	some b in tfplan.resources("aws_s3_bucket")
	bucket_addr := sprintf("aws_s3_bucket.%s", [b.name])
	not exceptions[bucket_addr]
	algs := algorithms_for(object.get(b, "module_address", ""), bucket_addr)
	count(algs & kms_algorithms) == 0
	msg := sprintf("%s has no SSE-KMS default encryption (found: %v)", [b.address, algs])
}

deny contains msg if {
	some b in tfplan.resources("aws_s3_bucket")
	bucket_addr := sprintf("aws_s3_bucket.%s", [b.name])
	exceptions[bucket_addr]
	algs := algorithms_for(object.get(b, "module_address", ""), bucket_addr)
	count(algs) == 0
	msg := sprintf("%s is exempt from KMS but has no default encryption at all", [b.address])
}
