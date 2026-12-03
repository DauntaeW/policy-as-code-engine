package main

import rego.v1

# AWS-GOV-004 — Mandatory Tag Value Validation
# Mandatory values must not be empty or whitespace-only.

# --------------------------------------------------
# Confirmed invalid values
# --------------------------------------------------

violations contains violation if {
	some rc in input.resource_changes

	gov_is_supported_resource(rc)
	gov_is_active(rc)

	after := gov_after(rc)
	unknown := gov_after_unknown(rc)
	tags := gov_tags(after)

	not gov_tag_map_unknown(unknown)

	some key in gov_required_tags
	key in object.keys(tags)

	not gov_tag_key_unknown(unknown, key)

	value := tags[key]

	not is_string(value)

	violation := gov_violation(
		"AWS-GOV-004",
		"Mandatory Tag Value Validation",
		"MEDIUM",
		rc.address,
		sprintf(
			"Required tag '%s' contains a null or invalid value.",
			[key],
		),
		sprintf(
			"Provide a non-empty string value for the '%s' tag.",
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

	not gov_tag_map_unknown(unknown)

	some key in gov_required_tags
	key in object.keys(tags)

	value := tags[key]
	is_string(value)

	trim(value, " \t\n\r") == ""

	violation := gov_violation(
		"AWS-GOV-004",
		"Mandatory Tag Value Validation",
		"MEDIUM",
		rc.address,
		sprintf(
			"Required tag '%s' contains an empty or whitespace-only value.",
			[key],
		),
		sprintf(
			"Provide a non-empty, non-whitespace value for the '%s' tag.",
			[key],
		),
	)
}

# --------------------------------------------------
# Indeterminate values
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
		"AWS-GOV-004",
		"Mandatory Tag Value Validation",
		"MEDIUM",
		rc.address,
		sprintf(
			"The value of required tag '%s' cannot be validated because the planned tag map is unknown.",
			[key],
		),
		sprintf(
			"Ensure the '%s' tag value is explicitly determined during Terraform planning.",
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

	not gov_tag_map_unknown(unknown)

	some key in gov_required_tags
	key in object.keys(tags)
	gov_tag_key_unknown(unknown, key)

	value := tags[key]
	not is_string(value)

	violation := gov_violation(
		"AWS-GOV-004",
		"Mandatory Tag Value Validation",
		"MEDIUM",
		rc.address,
		sprintf(
			"The value of required tag '%s' is unknown at plan time.",
			[key],
		),
		sprintf(
			"Ensure the '%s' tag value is explicitly determined during Terraform planning.",
			[key],
		),
	)
}
