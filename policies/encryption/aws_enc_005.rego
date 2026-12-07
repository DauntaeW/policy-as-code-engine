package main

import rego.v1

# ==================================================
# AWS-ENC-005 — EFS Encryption Enforcement
#
# Scope:
#   aws_efs_file_system
#
# Explicit false is a confirmed violation.
# Unknown encrypted values are indeterminate.
# KMS key selection is outside this policy's scope.
# ==================================================

# --------------------------------------------------
# Lifecycle handling
# --------------------------------------------------

enc005_is_active(rc) if {
	actions := object.get(
		object.get(rc, "change", {}),
		"actions",
		[],
	)
	"create" in actions
}

enc005_is_active(rc) if {
	actions := object.get(
		object.get(rc, "change", {}),
		"actions",
		[],
	)
	"update" in actions
}

# --------------------------------------------------
# Unknown-value detection
# --------------------------------------------------

enc005_encryption_is_unknown(rc) if {
	change := object.get(rc, "change", {})
	unknown := object.get(change, "after_unknown", {})

	object.get(unknown, "encrypted", false) == true
}

# --------------------------------------------------
# Canonical violation builder
# --------------------------------------------------

enc005_violation(address, message, remediation) := {
	"policy_id": "AWS-ENC-005",
	"title": "EFS Encryption Enforcement",
	"severity": "HIGH",
	"category": "ENCRYPTION",
	"resource": address,
	"message": message,
	"remediation": remediation,
}

enc005_remediation := "Set encrypted = true in the aws_efs_file_system resource and regenerate the Terraform plan."

# --------------------------------------------------
# Confirmed violations
# --------------------------------------------------

violations contains violation if {
	some rc in input.resource_changes

	rc.type == "aws_efs_file_system"
	enc005_is_active(rc)

	change := object.get(rc, "change", {})
	after := object.get(change, "after", {})

	object.get(after, "encrypted", null) == false

	violation := enc005_violation(
		rc.address,
		"EFS encryption at rest is explicitly disabled.",
		enc005_remediation,
	)
}

# --------------------------------------------------
# Indeterminate findings
# --------------------------------------------------

# A known false value takes precedence over an unknown
# marker on the same attribute.

violations contains violation if {
	some rc in input.resource_changes

	rc.type == "aws_efs_file_system"
	enc005_is_active(rc)

	change := object.get(rc, "change", {})
	after := object.get(change, "after", {})

	enc005_encryption_is_unknown(rc)

	object.get(after, "encrypted", null) != false

	violation := enc005_violation(
		rc.address,
		"EFS encryption at rest cannot be verified because the planned encryption value is unknown.",
		enc005_remediation,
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
