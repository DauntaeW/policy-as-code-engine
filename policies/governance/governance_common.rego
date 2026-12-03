package main

import rego.v1

# --------------------------------------------------
# Shared governance scope
# --------------------------------------------------

gov_supported_resource_types := {
	"aws_ebs_volume",
	"aws_instance",
	"aws_launch_template",
	"aws_s3_bucket",
	"aws_db_instance",
	"aws_rds_cluster",
	"aws_security_group",
}

gov_required_tags := {
	"Environment",
	"Owner",
	"Project",
}

gov_is_supported_resource(rc) if {
	rc.type in gov_supported_resource_types
}

# --------------------------------------------------
# Lifecycle handling
# --------------------------------------------------

gov_is_active(rc) if {
	actions := object.get(
		object.get(rc, "change", {}),
		"actions",
		[],
	)

	"create" in actions
}

gov_is_active(rc) if {
	actions := object.get(
		object.get(rc, "change", {}),
		"actions",
		[],
	)

	"update" in actions
}

# --------------------------------------------------
# Terraform plan accessors
# --------------------------------------------------

gov_after(rc) := after if {
	after := object.get(
		object.get(rc, "change", {}),
		"after",
		{},
	)

	is_object(after)
} else := {}

gov_after_unknown(rc) := unknown if {
	unknown := object.get(
		object.get(rc, "change", {}),
		"after_unknown",
		{},
	)

	is_object(unknown)
} else := {}

gov_tags(after) := tags if {
	tags := object.get(after, "tags", {})
	is_object(tags)
} else := {}

gov_unknown_tags(unknown) := tags if {
	tags := object.get(unknown, "tags", {})
	is_object(tags)
} else := {}

gov_tag_map_unknown(unknown) if {
	object.get(unknown, "tags", false) == true
}

gov_tag_key_unknown(unknown, key) if {
	tags := gov_unknown_tags(unknown)
	object.get(tags, key, false) == true
}

# --------------------------------------------------
# Canonical violation builder
# --------------------------------------------------

gov_violation(
	policy_id,
	title,
	severity,
	address,
	message,
	remediation,
) := {
	"policy_id": policy_id,
	"title": title,
	"severity": severity,
	"category": "GOVERNANCE",
	"resource": address,
	"message": message,
	"remediation": remediation,
}

# --------------------------------------------------
# Shared Conftest adapter
# --------------------------------------------------

deny contains result if {
	some violation in violations

	result := object.union(
		violation,
		{"msg": violation.message},
	)
}
