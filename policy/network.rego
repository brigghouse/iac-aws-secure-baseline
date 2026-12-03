# METADATA
# title: No SSH or RDP from the internet
# description: >-
#   Network ACL rules and security group rules must not allow ingress from
#   0.0.0.0/0 or ::/0 to port 22 or 3389. Maps to CIS AWS Foundations 5.1-5.3
#   and Security Hub EC2.21 / EC2.53 / EC2.54.
package terraform.network

import data.lib.tfplan
import rego.v1

admin_ports := {22, 3389}

open_cidrs := {"0.0.0.0/0", "::/0"}

all_protocols := {"-1", "all"}

tcp_or_udp := {"tcp", "6", "udp", "17"}

covers(proto, _, _, _) if proto in all_protocols

covers(proto, from, to, port) if {
	proto in tcp_or_udp
	from <= port
	port <= to
}

# --- Network ACL rules -----------------------------------------------------

deny contains msg if {
	some rc in tfplan.resources("aws_network_acl_rule")
	a := rc.change.after
	a.egress == false
	a.rule_action == "allow"
	cidr := object.get(a, "cidr_block", object.get(a, "ipv6_cidr_block", ""))
	cidr in open_cidrs
	some port in admin_ports
	covers(lower(sprintf("%v", [a.protocol])), object.get(a, "from_port", 0), object.get(a, "to_port", 0), port)
	msg := sprintf("%s allows ingress from %s to port %d", [rc.address, cidr, port])
}

# --- Security groups (inline rules) ---------------------------------------

sg_types := {"aws_security_group", "aws_default_security_group"}

deny contains msg if {
	some t in sg_types
	some rc in tfplan.resources(t)
	some rule in object.get(rc.change.after, "ingress", [])
	some cidr in array.concat(object.get(rule, "cidr_blocks", []), object.get(rule, "ipv6_cidr_blocks", []))
	cidr in open_cidrs
	some port in admin_ports
	covers(lower(rule.protocol), rule.from_port, rule.to_port, port)
	msg := sprintf("%s allows ingress from %s to port %d", [rc.address, cidr, port])
}

# --- Security group rules (standalone resources) --------------------------

deny contains msg if {
	some rc in tfplan.resources("aws_security_group_rule")
	a := rc.change.after
	a.type == "ingress"
	some cidr in array.concat(object.get(a, "cidr_blocks", []), object.get(a, "ipv6_cidr_blocks", []))
	cidr in open_cidrs
	some port in admin_ports
	covers(lower(a.protocol), a.from_port, a.to_port, port)
	msg := sprintf("%s allows ingress from %s to port %d", [rc.address, cidr, port])
}

deny contains msg if {
	some rc in tfplan.resources("aws_vpc_security_group_ingress_rule")
	a := rc.change.after
	cidr := object.get(a, "cidr_ipv4", object.get(a, "cidr_ipv6", ""))
	cidr in open_cidrs
	some port in admin_ports
	covers(lower(a.ip_protocol), object.get(a, "from_port", 0), object.get(a, "to_port", 0), port)
	msg := sprintf("%s allows ingress from %s to port %d", [rc.address, cidr, port])
}
