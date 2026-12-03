package main

import rego.v1

# AWS-GOV-003 — Approved Environment Values

gov003_approved_environments := {
	"dev",
	"staging",
	"prod",
}

gov003_is_approved_environment(value) if {
	value in gov003_approved_environments
}

# --------------------------------------------------
# Confirmed unapproved values
# --------------------------------------------------

violations contains violation if {
	some rc in input.resource_changes

	gov_is_supported_resource(rc)
	gov_is_active(rc)

	after := gov_after(rc)
	unknown := gov_after_unknown(rc)
	tags := gov_tags(after)

	not gov_tag_map_unknown(unknown)

	"Environment" in object.keys(tags)

	value := tags.Environment
	is_string(value)

	trim(value, " \t\n\r") != ""

	not gov003_is_approved_environment(value)

	violation := gov_violation(
		"AWS-GOV-003",
		"Approved Environment Values",
		"MEDIUM",
		rc.address,
		sprintf(
			"Environment value '%s' is not approved. Allowed values: dev, staging, prod.",
			[value],
		),
		"Set Environment to exactly dev, staging, or prod.",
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

	gov_tag_map_unknown(unknown)

	violation := gov_violation(
		"AWS-GOV-003",
		"Approved Environment Values",
		"MEDIUM",
		rc.address,
		"Environment compliance cannot be determined because the planned tag map is unknown.",
		"Ensure the Environment tag is explicitly configured and known during Terraform planning.",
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

	"Environment" in object.keys(tags)
	gov_tag_key_unknown(unknown, "Environment")

	value := object.get(tags, "Environment", null)
	not is_string(value)

	violation := gov_violation(
		"AWS-GOV-003",
		"Approved Environment Values",
		"MEDIUM",
		rc.address,
		"Environment compliance cannot be determined because its planned value is unknown.",
		"Ensure the Environment tag is explicitly configured and known during Terraform planning.",
	)
}
