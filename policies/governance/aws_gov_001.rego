package main

import rego.v1

# AWS-GOV-001 — Mandatory Resource Tags
# Requires Environment, Owner, and Project.

# --------------------------------------------------
# Confirmed missing tags
# --------------------------------------------------

violations contains violation if {
	some rc in input.resource_changes

	gov_is_supported_resource(rc)
	gov_is_active(rc)

	after := gov_after(rc)
	unknown := gov_after_unknown(rc)
	tags := gov_tags(after)

	some key in gov_required_tags

	not gov_tag_map_unknown(unknown)
	not key in object.keys(tags)
	not gov_tag_key_unknown(unknown, key)

	violation := gov_violation(
		"AWS-GOV-001",
		"Mandatory Resource Tags",
		"MEDIUM",
		rc.address,
		sprintf("Required tag '%s' is missing.", [key]),
		sprintf(
			"Add the required '%s' tag with the appropriate organizational value.",
			[key],
		),
	)
}

# --------------------------------------------------
# Indeterminate tag presence
# --------------------------------------------------

violations contains violation if {
	some rc in input.resource_changes

	gov_is_supported_resource(rc)
	gov_is_active(rc)

	after := gov_after(rc)
	unknown := gov_after_unknown(rc)
	tags := gov_tags(after)

	some key in gov_required_tags

	gov_tag_map_unknown(unknown)

	violation := gov_violation(
		"AWS-GOV-001",
		"Mandatory Resource Tags",
		"MEDIUM",
		rc.address,
		sprintf(
			"Required tag '%s' cannot be verified because the planned tag map is unknown.",
			[key],
		),
		sprintf(
			"Ensure the '%s' tag is explicitly determined in the Terraform plan.",
			[key],
		),
	)
}

violations contains violation if {
	some rc in input.resource_changes

	gov_is_supported_resource(rc)
	gov_is_active(rc)

	after := gov_after(rc)
	unknown := gov_after_unknown(rc)
	tags := gov_tags(after)

	some key in gov_required_tags

	not gov_tag_map_unknown(unknown)
	not key in object.keys(tags)
	gov_tag_key_unknown(unknown, key)

	violation := gov_violation(
		"AWS-GOV-001",
		"Mandatory Resource Tags",
		"MEDIUM",
		rc.address,
		sprintf(
			"Required tag '%s' presence cannot be determined at plan time.",
			[key],
		),
		sprintf(
			"Ensure the '%s' tag is explicitly configured and known during planning.",
			[key],
		),
	)
}
