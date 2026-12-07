package main

import rego.v1

# ==================================================
# AWS-ENC-005 — EFS Encryption Unit Tests
# ==================================================

# --------------------------------------------------
# Test constants and helpers
# --------------------------------------------------

enc005_test_remediation := "Set encrypted = true in the aws_efs_file_system resource and regenerate the Terraform plan."

enc005_test_make_change(
	resource_type,
	address,
	actions,
	after,
	after_unknown,
) := {
	"address": address,
	"type": resource_type,
	"change": {
		"actions": actions,
		"after": after,
		"after_unknown": after_unknown,
	},
}

enc005_test_make_plan(changes) := {
	"resource_changes": changes,
}

enc005_test_findings(plan) := findings if {
	all := data.main.violations with input as plan

	findings := {
	violation |
		some violation in all
		violation.policy_id == "AWS-ENC-005"
	}
}

enc005_test_denials(plan) := denials if {
	all := data.main.deny with input as plan

	denials := {
	denial |
		some denial in all
		denial.policy_id == "AWS-ENC-005"
	}
}

# --------------------------------------------------
# Detection and compliance
# --------------------------------------------------

test_enc005_encryption_enabled_is_compliant if {
	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.compliant",
			["create"],
			{
				"encrypted": true,
				"kms_key_id": null,
			},
			{},
		),
	])

	count(enc005_test_findings(plan)) == 0
}

test_enc005_explicitly_disabled_encryption_is_denied if {
	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.unencrypted",
			["create"],
			{
				"encrypted": false,
				"kms_key_id": null,
			},
			{},
		),
	])

	findings := enc005_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.policy_id == "AWS-ENC-005"
	finding.resource == "aws_efs_file_system.unencrypted"
	finding.message == "EFS encryption at rest is explicitly disabled."
	finding.remediation == enc005_test_remediation
}

# --------------------------------------------------
# Unknown-value handling
# --------------------------------------------------

test_enc005_unknown_encryption_is_indeterminate if {
	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.unknown_encryption",
			["create"],
			{
				"encrypted": null,
				"kms_key_id": null,
			},
			{
				"encrypted": true,
				"kms_key_id": true,
			},
		),
	])

	findings := enc005_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.resource == "aws_efs_file_system.unknown_encryption"
	finding.message == "EFS encryption at rest cannot be verified because the planned encryption value is unknown."
}

test_enc005_omitted_encryption_attribute_is_indeterminate if {
	# Matches the observed Terraform plan representation:
	# after.encrypted = null
	# after_unknown.encrypted = true

	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.omitted_encryption",
			["create"],
			{
				"encrypted": null,
			},
			{
				"encrypted": true,
			},
		),
	])

	findings := enc005_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "EFS encryption at rest cannot be verified because the planned encryption value is unknown."
}

test_enc005_unknown_kms_key_does_not_create_finding if {
	# KMS key selection is outside AWS-ENC-005 scope.

	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.unknown_kms",
			["create"],
			{
				"encrypted": true,
				"kms_key_id": null,
			},
			{
				"kms_key_id": true,
			},
		),
	])

	count(enc005_test_findings(plan)) == 0
}

test_enc005_known_false_takes_precedence_over_unknown_marker if {
	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.false_and_unknown",
			["create"],
			{
				"encrypted": false,
			},
			{
				"encrypted": true,
			},
		),
	])

	findings := enc005_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "EFS encryption at rest is explicitly disabled."
}

test_enc005_unrelated_unknown_attribute_is_ignored if {
	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.unrelated_unknown",
			["create"],
			{
				"encrypted": true,
			},
			{
				"creation_token": true,
				"kms_key_id": true,
				"tags": true,
			},
		),
	])

	count(enc005_test_findings(plan)) == 0
}

# --------------------------------------------------
# Resource scope
# --------------------------------------------------

test_enc005_non_efs_resource_is_ignored if {
	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.out_of_scope",
			["create"],
			{
				"encrypted": false,
			},
			{},
		),
	])

	count(enc005_test_findings(plan)) == 0
}

# --------------------------------------------------
# Lifecycle behavior
# --------------------------------------------------

test_enc005_create_update_and_replacements_are_evaluated if {
	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.create",
			["create"],
			{"encrypted": false},
			{},
		),
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.update",
			["update"],
			{"encrypted": false},
			{},
		),
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.replace_delete_create",
			["delete", "create"],
			{"encrypted": false},
			{},
		),
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.replace_create_delete",
			["create", "delete"],
			{"encrypted": false},
			{},
		),
	])

	count(enc005_test_findings(plan)) == 4
}

test_enc005_delete_only_and_noop_are_ignored if {
	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.delete",
			["delete"],
			{"encrypted": false},
			{},
		),
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.noop",
			["no-op"],
			{"encrypted": false},
			{},
		),
	])

	count(enc005_test_findings(plan)) == 0
}

# --------------------------------------------------
# Multiple resources and finding isolation
# --------------------------------------------------

test_enc005_multiple_efs_resources_are_evaluated_independently if {
	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.compliant",
			["create"],
			{"encrypted": true},
			{},
		),
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.noncompliant",
			["create"],
			{"encrypted": false},
			{},
		),
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.indeterminate",
			["create"],
			{"encrypted": null},
			{"encrypted": true},
		),
	])

	findings := enc005_test_findings(plan)

	count(findings) == 2

	messages := {finding.message | some finding in findings}

	messages == {
		"EFS encryption at rest is explicitly disabled.",
		"EFS encryption at rest cannot be verified because the planned encryption value is unknown.",
	}
}

# --------------------------------------------------
# Violation contract
# --------------------------------------------------

test_enc005_violation_has_exactly_seven_canonical_fields if {
	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.contract",
			["create"],
			{"encrypted": false},
			{},
		),
	])

	findings := enc005_test_findings(plan)

	count(findings) == 1

	some finding in findings

	actual_keys := {key | some key in object.keys(finding)}

	actual_keys == {
		"policy_id",
		"title",
		"severity",
		"category",
		"resource",
		"message",
		"remediation",
	}

	finding.policy_id == "AWS-ENC-005"
	finding.title == "EFS Encryption Enforcement"
	finding.severity == "HIGH"
	finding.category == "ENCRYPTION"
	finding.resource == "aws_efs_file_system.contract"
	finding.message == "EFS encryption at rest is explicitly disabled."
	finding.remediation == enc005_test_remediation
}

test_enc005_indeterminate_finding_uses_canonical_contract if {
	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.unknown_contract",
			["create"],
			{"encrypted": null},
			{"encrypted": true},
		),
	])

	findings := enc005_test_findings(plan)

	count(findings) == 1

	some finding in findings

	actual_keys := {key | some key in object.keys(finding)}

	actual_keys == {
		"policy_id",
		"title",
		"severity",
		"category",
		"resource",
		"message",
		"remediation",
	}

	finding.policy_id == "AWS-ENC-005"
	finding.severity == "HIGH"
	finding.category == "ENCRYPTION"
	finding.message == "EFS encryption at rest cannot be verified because the planned encryption value is unknown."
	finding.remediation == enc005_test_remediation
}

# --------------------------------------------------
# Conftest adapter
# --------------------------------------------------

test_enc005_conftest_adapter_exposes_msg if {
	plan := enc005_test_make_plan([
		enc005_test_make_change(
			"aws_efs_file_system",
			"aws_efs_file_system.adapter",
			["create"],
			{"encrypted": false},
			{},
		),
	])

	denials := enc005_test_denials(plan)

	count(denials) == 1

	some denial in denials

	denial.policy_id == "AWS-ENC-005"
	denial.msg == denial.message
}
