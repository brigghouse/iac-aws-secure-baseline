# METADATA
# title: CloudWatch log groups are KMS-encrypted and kept for a year
# description: >-
#   Every aws_cloudwatch_log_group must set kms_key_id and keep events for at
#   least 365 days. Retention 0 (never expire) is rejected too, because an
#   unbounded log group is a cost decision that should be explicit.
package terraform.logs

import data.lib.tfplan
import rego.v1

min_retention := 365

has_kms(rc) if tfplan.unknown(rc, "kms_key_id")

has_kms(rc) if {
	key := object.get(rc.change.after, "kms_key_id", "")
	is_string(key)
	startswith(key, "arn:")
}

deny contains msg if {
	some rc in tfplan.resources("aws_cloudwatch_log_group")
	not has_kms(rc)
	msg := sprintf("%s is not encrypted with a KMS key", [rc.address])
}

deny contains msg if {
	some rc in tfplan.resources("aws_cloudwatch_log_group")
	days := object.get(rc.change.after, "retention_in_days", 0)
	days < min_retention
	msg := sprintf("%s keeps logs for %v days; at least %d required", [rc.address, days, min_retention])
}
