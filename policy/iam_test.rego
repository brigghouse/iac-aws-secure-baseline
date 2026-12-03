package terraform.iam_test

import data.terraform.iam
import rego.v1

role_policy(doc) := {"resource_changes": [{
	"address": "aws_iam_role_policy.p",
	"type": "aws_iam_role_policy",
	"name": "p",
	"change": {"actions": ["create"], "after": {"policy": json.marshal(doc)}, "after_unknown": {}},
}]}

test_star_star_denied if {
	count(iam.deny) == 1 with input as role_policy({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
}

test_star_colon_star_in_list_denied if {
	count(iam.deny) == 1 with input as role_policy({"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "*:*"], "Resource": ["*"]}]})
}

test_single_statement_object_denied if {
	count(iam.deny) == 1 with input as role_policy({"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}})
}

test_not_action_on_everything_denied if {
	count(iam.deny) == 1 with input as role_policy({"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]})
}

test_deny_star_star_allowed if {
	count(iam.deny) == 0 with input as role_policy({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})
}

test_scoped_policy_allowed if {
	count(iam.deny) == 0 with input as role_policy({"Statement": [{"Effect": "Allow", "Action": ["logs:PutLogEvents"], "Resource": "arn:aws:logs:eu-west-2:111111111111:log-group:x:*"}]})
}

test_star_action_on_scoped_resource_allowed if {
	# Not full admin; other rules (checkov CKV_AWS_290 etc.) cover this.
	count(iam.deny) == 0 with input as role_policy({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::bucket/*"}]})
}

test_unknown_policy_warns if {
	count(iam.warn) == 1 with input as {"resource_changes": [{
		"address": "aws_iam_role_policy.p",
		"type": "aws_iam_role_policy",
		"name": "p",
		"change": {"actions": ["create"], "after": {}, "after_unknown": {"policy": true}},
	}]}
}

attachment(role, arn) := {"resource_changes": [{
	"address": "aws_iam_role_policy_attachment.a",
	"type": "aws_iam_role_policy_attachment",
	"name": "a",
	"change": {"actions": ["create"], "after": {"role": role, "policy_arn": arn}},
}]}

test_admin_on_break_glass_allowed if {
	count(iam.deny) == 0 with input as attachment("baseline-dev-break-glass", "arn:aws:iam::aws:policy/AdministratorAccess")
}

test_admin_on_other_role_denied if {
	count(iam.deny) == 1 with input as attachment("baseline-dev-auditor", "arn:aws:iam::aws:policy/AdministratorAccess")
}

test_security_audit_allowed if {
	count(iam.deny) == 0 with input as attachment("baseline-dev-auditor", "arn:aws:iam::aws:policy/SecurityAudit")
}
