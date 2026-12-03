# METADATA
# title: No IAM policy grants Action "*" on Resource "*"
# description: >-
#   Inline and customer managed IAM policies must not contain an Allow
#   statement with Action "*" (or NotAction) on Resource "*". The AWS managed
#   AdministratorAccess policy may only be attached to the break-glass role.
#   Maps to CIS AWS Foundations 1.16 and Security Hub IAM.1 / IAM.21.
package terraform.iam

import data.lib.tfplan
import rego.v1

policy_attrs := {
	"aws_iam_policy": "policy",
	"aws_iam_role_policy": "policy",
	"aws_iam_user_policy": "policy",
	"aws_iam_group_policy": "policy",
}

statements(doc) := tfplan.as_list(doc.Statement)

full_wildcard(s) if {
	s.Effect == "Allow"
	some a in tfplan.as_list(object.get(s, "Action", []))
	a in {"*", "*:*"}
	"*" in tfplan.as_list(object.get(s, "Resource", []))
}

# Allow + NotAction + Resource "*" grants everything except a short list.
full_wildcard(s) if {
	s.Effect == "Allow"
	object.get(s, "NotAction", null) != null
	"*" in tfplan.as_list(object.get(s, "Resource", []))
}

deny contains msg if {
	some type, attr in policy_attrs
	some rc in tfplan.resources(type)
	raw := object.get(rc.change.after, attr, null)
	is_string(raw)
	some s in statements(json.unmarshal(raw))
	full_wildcard(s)
	msg := sprintf("%s has an Allow statement on Action \"*\" and Resource \"*\" (sid: %v)", [rc.address, object.get(s, "Sid", "none")])
}

# A policy that is only known at apply time cannot be checked here. Report it
# so the gap is visible instead of passing silently.
warn contains msg if {
	some type, attr in policy_attrs
	some rc in tfplan.resources(type)
	tfplan.unknown(rc, attr)
	msg := sprintf("%s: policy document is only known after apply and was not checked", [rc.address])
}

deny contains msg if {
	some rc in tfplan.resources("aws_iam_role_policy_attachment")
	endswith(rc.change.after.policy_arn, ":policy/AdministratorAccess")
	not endswith(rc.change.after.role, "-break-glass")
	msg := sprintf("%s attaches AdministratorAccess to %s; only the break-glass role may hold it", [rc.address, rc.change.after.role])
}
