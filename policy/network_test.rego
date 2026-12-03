package terraform.network_test

import data.terraform.network
import rego.v1

nacl(after) := {"resource_changes": [{
	"address": "aws_network_acl_rule.r",
	"type": "aws_network_acl_rule",
	"name": "r",
	"change": {"actions": ["create"], "after": after},
}]}

test_nacl_ssh_from_internet_denied if {
	count(network.deny) == 1 with input as nacl({"egress": false, "rule_action": "allow", "cidr_block": "0.0.0.0/0", "protocol": "tcp", "from_port": 22, "to_port": 22})
}

test_nacl_wide_range_covering_rdp_denied if {
	some msg in network.deny with input as nacl({"egress": false, "rule_action": "allow", "cidr_block": "0.0.0.0/0", "protocol": "6", "from_port": 1024, "to_port": 65535})
	contains(msg, "port 3389")
}

test_nacl_all_protocols_from_internet_denied if {
	count(network.deny) == 2 with input as nacl({"egress": false, "rule_action": "allow", "cidr_block": "0.0.0.0/0", "protocol": "-1", "from_port": 0, "to_port": 0})
}

test_nacl_ipv6_any_denied if {
	count(network.deny) > 0 with input as nacl({"egress": false, "rule_action": "allow", "ipv6_cidr_block": "::/0", "protocol": "tcp", "from_port": 22, "to_port": 22})
}

test_nacl_https_allowed if {
	count(network.deny) == 0 with input as nacl({"egress": false, "rule_action": "allow", "cidr_block": "0.0.0.0/0", "protocol": "tcp", "from_port": 443, "to_port": 443})
}

test_nacl_ephemeral_from_32768_allowed if {
	count(network.deny) == 0 with input as nacl({"egress": false, "rule_action": "allow", "cidr_block": "0.0.0.0/0", "protocol": "tcp", "from_port": 32768, "to_port": 65535})
}

test_nacl_deny_rule_ignored if {
	count(network.deny) == 0 with input as nacl({"egress": false, "rule_action": "deny", "cidr_block": "0.0.0.0/0", "protocol": "tcp", "from_port": 22, "to_port": 22})
}

test_nacl_egress_ignored if {
	count(network.deny) == 0 with input as nacl({"egress": true, "rule_action": "allow", "cidr_block": "0.0.0.0/0", "protocol": "tcp", "from_port": 22, "to_port": 22})
}

test_nacl_vpc_cidr_allowed if {
	count(network.deny) == 0 with input as nacl({"egress": false, "rule_action": "allow", "cidr_block": "10.0.0.0/16", "protocol": "-1", "from_port": 0, "to_port": 0})
}

test_security_group_inline_rdp_denied if {
	count(network.deny) == 1 with input as {"resource_changes": [{
		"address": "aws_security_group.web",
		"type": "aws_security_group",
		"name": "web",
		"change": {"actions": ["create"], "after": {"ingress": [{"cidr_blocks": ["0.0.0.0/0"], "protocol": "tcp", "from_port": 3389, "to_port": 3389}]}},
	}]}
}

test_security_group_rule_ssh_denied if {
	count(network.deny) == 1 with input as {"resource_changes": [{
		"address": "aws_security_group_rule.ssh",
		"type": "aws_security_group_rule",
		"name": "ssh",
		"change": {"actions": ["create"], "after": {"type": "ingress", "cidr_blocks": ["0.0.0.0/0"], "protocol": "tcp", "from_port": 22, "to_port": 22}},
	}]}
}

test_vpc_ingress_rule_ssh_denied if {
	count(network.deny) == 1 with input as {"resource_changes": [{
		"address": "aws_vpc_security_group_ingress_rule.ssh",
		"type": "aws_vpc_security_group_ingress_rule",
		"name": "ssh",
		"change": {"actions": ["create"], "after": {"cidr_ipv4": "0.0.0.0/0", "ip_protocol": "tcp", "from_port": 22, "to_port": 22}},
	}]}
}

test_deleted_resource_ignored if {
	count(network.deny) == 0 with input as {"resource_changes": [{
		"address": "aws_network_acl_rule.old",
		"type": "aws_network_acl_rule",
		"name": "old",
		"change": {"actions": ["delete"], "after": null},
	}]}
}
