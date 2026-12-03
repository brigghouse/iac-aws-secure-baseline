# Helpers for reading `terraform show -json` plan output.
package lib.tfplan

import rego.v1

# Resource changes of one type that will exist after apply.
resources(type) := [r |
	some r in input.resource_changes
	r.type == type
	not is_delete(r)
]

is_delete(r) if r.change.actions == ["delete"]

# Configuration-block resources for a module address ("" = root module).
# Supports the root module and one level of module calls, which is how this
# repository is laid out.
config_resources("") := object.get(input.configuration.root_module, "resources", [])

config_resources(module_address) := object.get(input.configuration.root_module.module_calls[name].module, "resources", []) if {
	startswith(module_address, "module.")
	name := substring(module_address, 7, -1)
}

# The configuration entry that produced a resource change.
config_for(rc) := c if {
	some c in config_resources(object.get(rc, "module_address", ""))
	c.address == sprintf("%s.%s", [rc.type, rc.name])
}

# References made by one attribute expression of a resource change.
references(rc, attr) := object.get(object.get(config_for(rc).expressions, attr, {}), "references", [])

# Value of an attribute after apply, or "unknown" if it is only known at apply.
unknown(rc, attr) if rc.change.after_unknown[attr] == true

# Normalise a value that may be a string or a list into a list.
as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)
