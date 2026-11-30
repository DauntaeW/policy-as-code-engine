package main

import rego.v1

# ==================================================
# AWS-ENC-003 — RDS Storage Encryption
#
# Scope:
#   aws_db_instance
#   aws_rds_cluster
#
# Explicit false is a confirmed violation.
# Unknown storage_encrypted values are indeterminate.
# Known null values do not independently trigger findings.
#
# KMS key enforcement belongs to AWS-ENC-004.
# ==================================================

# --------------------------------------------------
# Lifecycle handling
# --------------------------------------------------

enc003_is_active(rc) if {
	change := object.get(rc, "change", {})
	actions := object.get(change, "actions", [])
	"create" in actions
}

enc003_is_active(rc) if {
	change := object.get(rc, "change", {})
	actions := object.get(change, "actions", [])
	"update" in actions
}

enc003_is_delete_only(rc) if {
	change := object.get(rc, "change", {})
	actions := object.get(change, "actions", [])
	actions == ["delete"]
}

# --------------------------------------------------
# Resource scope
# --------------------------------------------------

enc003_is_supported_resource(rc) if {
	rc.type == "aws_db_instance"
}

enc003_is_supported_resource(rc) if {
	rc.type == "aws_rds_cluster"
}

# --------------------------------------------------
# Unknown-value detection
# --------------------------------------------------

enc003_storage_encryption_unknown(rc) if {
	change := object.get(rc, "change", {})
	unknown := object.get(change, "after_unknown", {})

	object.get(unknown, "storage_encrypted", false) == true
}

# --------------------------------------------------
# Canonical violation builder
# --------------------------------------------------

enc003_violation(address, message, remediation) := {
	"policy_id": "AWS-ENC-003",
	"title": "RDS Storage Encryption",
	"severity": "HIGH",
	"category": "ENCRYPTION",
	"resource": address,
	"message": message,
	"remediation": remediation,
}

# --------------------------------------------------
# Confirmed violations
# --------------------------------------------------

# Explicitly disabled RDS storage encryption.
violations contains violation if {
	some rc in input.resource_changes

	enc003_is_supported_resource(rc)
	enc003_is_active(rc)
	not enc003_is_delete_only(rc)

	change := object.get(rc, "change", {})
	after := object.get(change, "after", {})

	after.storage_encrypted == false

	violation := enc003_violation(
		rc.address,
		"RDS storage encryption is explicitly disabled.",
		"Set storage_encrypted = true for the affected RDS resource.",
	)
}

# --------------------------------------------------
# Indeterminate findings
# --------------------------------------------------

# Encryption state cannot be established because the
# relevant planned attribute is unknown.
#
# A known false value takes precedence over an unknown
# marker on the same attribute.
violations contains violation if {
	some rc in input.resource_changes

	enc003_is_supported_resource(rc)
	enc003_is_active(rc)
	not enc003_is_delete_only(rc)

	change := object.get(rc, "change", {})
	after := object.get(change, "after", {})

	enc003_storage_encryption_unknown(rc)

	storage_encrypted := object.get(after, "storage_encrypted", null)
	storage_encrypted != false

	violation := enc003_violation(
		rc.address,
		"RDS storage encryption compliance cannot be determined because the planned encryption setting is unknown.",
		"Ensure storage_encrypted is explicitly determined in the Terraform plan and regenerate the plan.",
	)
}

# --------------------------------------------------
# Conftest adapter
# --------------------------------------------------

deny contains result if {
	some violation in violations

	result := object.union(
		violation,
		{"msg": violation.message},
	)
}
