package main

import rego.v1

# ==================================================
# AWS-ENC-003 — RDS Storage Encryption Unit Tests
# ==================================================

# --------------------------------------------------
# Test helpers
# --------------------------------------------------

enc003_test_policy_violations(plan) := filtered if {
	all := data.main.violations with input as plan

	filtered := {
	violation |
		some violation in all
		violation.policy_id == "AWS-ENC-003"
	}
}

enc003_test_denials(plan) := filtered if {
	all := data.main.deny with input as plan

	filtered := {
	denial |
		some denial in all
		denial.policy_id == "AWS-ENC-003"
	}
}

enc003_test_make_change(
	resource_type,
	address,
	actions,
	after,
) := {
	"address": address,
	"type": resource_type,
	"change": {
		"actions": actions,
		"after": after,
		"after_unknown": {},
	},
}

enc003_test_make_change_with_unknown(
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

enc003_test_make_plan(changes) := {
	"resource_changes": changes,
}

# --------------------------------------------------
# Compliant configurations
# --------------------------------------------------

test_enc003_db_instance_encryption_enabled_is_compliant if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_db_instance",
			"aws_db_instance.enabled",
			["create"],
			{"storage_encrypted": true},
		),
	])

	count(enc003_test_policy_violations(plan)) == 0
}

test_enc003_rds_cluster_encryption_enabled_is_compliant if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_rds_cluster",
			"aws_rds_cluster.enabled",
			["create"],
			{"storage_encrypted": true},
		),
	])

	count(enc003_test_policy_violations(plan)) == 0
}

# A known null value is not equivalent to explicit false.
test_enc003_db_instance_known_null_is_not_denied if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_db_instance",
			"aws_db_instance.null_value",
			["create"],
			{"storage_encrypted": null},
		),
	])

	count(enc003_test_policy_violations(plan)) == 0
}

test_enc003_rds_cluster_known_null_is_not_denied if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_rds_cluster",
			"aws_rds_cluster.null_value",
			["create"],
			{"storage_encrypted": null},
		),
	])

	count(enc003_test_policy_violations(plan)) == 0
}

# --------------------------------------------------
# Confirmed violations
# --------------------------------------------------

test_enc003_explicit_false_is_detected_for_both_resource_types if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_db_instance",
			"aws_db_instance.disabled",
			["create"],
			{"storage_encrypted": false},
		),
		enc003_test_make_change(
			"aws_rds_cluster",
			"aws_rds_cluster.disabled",
			["create"],
			{"storage_encrypted": false},
		),
	])

	actual := enc003_test_policy_violations(plan)

	count(actual) == 2

	addresses := {
	violation.resource |
		some violation in actual
	}

	addresses == {
		"aws_db_instance.disabled",
		"aws_rds_cluster.disabled",
	}
}

test_enc003_false_value_has_confirmed_violation_metadata if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_db_instance",
			"aws_db_instance.confirmed",
			["create"],
			{"storage_encrypted": false},
		),
	])

	actual := enc003_test_policy_violations(plan)

	count(actual) == 1

	violation := actual[_]

	violation.policy_id == "AWS-ENC-003"
	violation.title == "RDS Storage Encryption"
	violation.severity == "HIGH"
	violation.category == "ENCRYPTION"
	violation.resource == "aws_db_instance.confirmed"
	violation.message == "RDS storage encryption is explicitly disabled."
	violation.remediation == "Set storage_encrypted = true for the affected RDS resource."
}

# --------------------------------------------------
# Indeterminate configurations
# --------------------------------------------------

test_enc003_unknown_storage_encryption_is_indeterminate_for_both_types if {
	plan := enc003_test_make_plan([
		enc003_test_make_change_with_unknown(
			"aws_db_instance",
			"aws_db_instance.unknown",
			["create"],
			{},
			{"storage_encrypted": true},
		),
		enc003_test_make_change_with_unknown(
			"aws_rds_cluster",
			"aws_rds_cluster.unknown",
			["create"],
			{"storage_encrypted": null},
			{"storage_encrypted": true},
		),
	])

	actual := enc003_test_policy_violations(plan)

	count(actual) == 2

	messages := {
	violation.message |
		some violation in actual
	}

	messages == {
		"RDS storage encryption compliance cannot be determined because the planned encryption setting is unknown.",
	}
}

test_enc003_unknown_value_has_indeterminate_remediation if {
	plan := enc003_test_make_plan([
		enc003_test_make_change_with_unknown(
			"aws_rds_cluster",
			"aws_rds_cluster.unknown",
			["create"],
			{},
			{"storage_encrypted": true},
		),
	])

	actual := enc003_test_policy_violations(plan)

	count(actual) == 1

	violation := actual[_]

	violation.message == "RDS storage encryption compliance cannot be determined because the planned encryption setting is unknown."
	violation.remediation == "Ensure storage_encrypted is explicitly determined in the Terraform plan and regenerate the plan."
}

# Explicit false takes precedence over an unknown marker
# on the same attribute.
test_enc003_explicit_false_takes_precedence_over_unknown_marker if {
	plan := enc003_test_make_plan([
		enc003_test_make_change_with_unknown(
			"aws_db_instance",
			"aws_db_instance.false_and_unknown",
			["create"],
			{"storage_encrypted": false},
			{"storage_encrypted": true},
		),
	])

	actual := enc003_test_policy_violations(plan)

	count(actual) == 1

	violation := actual[_]

	violation.message == "RDS storage encryption is explicitly disabled."
}

# Unknown KMS key values are outside ENC-003 scope.
test_enc003_unknown_kms_key_is_ignored_for_db_instance if {
	plan := enc003_test_make_plan([
		enc003_test_make_change_with_unknown(
			"aws_db_instance",
			"aws_db_instance.kms_unknown",
			["create"],
			{"storage_encrypted": true},
			{"kms_key_id": true},
		),
	])

	count(enc003_test_policy_violations(plan)) == 0
}

test_enc003_unknown_kms_key_is_ignored_for_rds_cluster if {
	plan := enc003_test_make_plan([
		enc003_test_make_change_with_unknown(
			"aws_rds_cluster",
			"aws_rds_cluster.kms_unknown",
			["create"],
			{"storage_encrypted": true},
			{"kms_key_id": true},
		),
	])

	count(enc003_test_policy_violations(plan)) == 0
}

# --------------------------------------------------
# Resource scope
# --------------------------------------------------

# Cluster instances inherit storage encryption from
# their parent cluster and are not independently evaluated.
test_enc003_rds_cluster_instance_is_out_of_scope if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_rds_cluster_instance",
			"aws_rds_cluster_instance.test",
			["create"],
			{"storage_encrypted": false},
		),
	])

	count(enc003_test_policy_violations(plan)) == 0
}

test_enc003_unrelated_resource_type_is_ignored if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.test",
			["create"],
			{"encrypted": false},
		),
	])

	count(enc003_test_policy_violations(plan)) == 0
}

# --------------------------------------------------
# Lifecycle behavior
# --------------------------------------------------

test_enc003_create_action_is_evaluated if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_db_instance",
			"aws_db_instance.create",
			["create"],
			{"storage_encrypted": false},
		),
	])

	count(enc003_test_policy_violations(plan)) == 1
}

test_enc003_update_action_is_evaluated if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_rds_cluster",
			"aws_rds_cluster.update",
			["update"],
			{"storage_encrypted": false},
		),
	])

	count(enc003_test_policy_violations(plan)) == 1
}

test_enc003_delete_create_replacement_is_evaluated if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_db_instance",
			"aws_db_instance.replace_delete_create",
			["delete", "create"],
			{"storage_encrypted": false},
		),
	])

	count(enc003_test_policy_violations(plan)) == 1
}

test_enc003_create_delete_replacement_is_evaluated if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_rds_cluster",
			"aws_rds_cluster.replace_create_delete",
			["create", "delete"],
			{"storage_encrypted": false},
		),
	])

	count(enc003_test_policy_violations(plan)) == 1
}

test_enc003_delete_only_action_is_ignored if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_db_instance",
			"aws_db_instance.delete",
			["delete"],
			{"storage_encrypted": false},
		),
	])

	count(enc003_test_policy_violations(plan)) == 0
}

test_enc003_noop_action_is_ignored if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_rds_cluster",
			"aws_rds_cluster.noop",
			["no-op"],
			{"storage_encrypted": false},
		),
	])

	count(enc003_test_policy_violations(plan)) == 0
}

# --------------------------------------------------
# Violation contract and Conftest adapter
# --------------------------------------------------

test_enc003_violation_has_exactly_seven_canonical_fields if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_db_instance",
			"aws_db_instance.contract",
			["create"],
			{"storage_encrypted": false},
		),
	])

	actual := enc003_test_policy_violations(plan)

	count(actual) == 1

	violation := actual[_]

	actual_keys := {
	key |
		some key in object.keys(violation)
	}

	expected_keys := {
		"policy_id",
		"title",
		"severity",
		"category",
		"resource",
		"message",
		"remediation",
	}

	actual_keys == expected_keys
}

test_enc003_conftest_adapter_exposes_msg if {
	plan := enc003_test_make_plan([
		enc003_test_make_change(
			"aws_rds_cluster",
			"aws_rds_cluster.adapter",
			["create"],
			{"storage_encrypted": false},
		),
	])

	denials := enc003_test_denials(plan)

	count(denials) == 1

	denial := denials[_]

	denial.msg == denial.message
	denial.policy_id == "AWS-ENC-003"
}
