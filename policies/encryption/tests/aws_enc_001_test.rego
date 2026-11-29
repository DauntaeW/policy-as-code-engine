package main

import rego.v1

# ==================================================
# AWS-ENC-001 — Unit Tests
# ==================================================

# --------------------------------------------------
# Test helpers
# --------------------------------------------------

enc001_test_policy_violations(plan) := filtered if {
	all := data.main.violations with input as plan

	filtered := {
	violation |
		some violation in all
		violation.policy_id == "AWS-ENC-001"
	}
}

enc001_test_denials(plan) := filtered if {
	all := data.main.deny with input as plan

	filtered := {
	denial |
		some denial in all
		denial.policy_id == "AWS-ENC-001"
	}
}

enc001_test_make_change(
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

enc001_test_make_change_with_unknown(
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

enc001_test_make_plan(changes) := {
	"resource_changes": changes,
}

# --------------------------------------------------
# Compliant configurations
# --------------------------------------------------

# All six supported EBS configuration paths accept
# explicit encryption.
test_enc001_all_supported_paths_accept_encryption if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.test",
			["create"],
			{"encrypted": true},
		),
		enc001_test_make_change(
			"aws_instance",
			"aws_instance.test",
			["create"],
			{
				"root_block_device": [{"encrypted": true}],
				"ebs_block_device": [{"encrypted": true}],
			},
		),
		enc001_test_make_change(
			"aws_launch_configuration",
			"aws_launch_configuration.test",
			["create"],
			{
				"root_block_device": [{"encrypted": true}],
				"ebs_block_device": [{"encrypted": true}],
			},
		),
		enc001_test_make_change(
			"aws_launch_template",
			"aws_launch_template.test",
			["create"],
			{
				"block_device_mappings": [{
					"ebs": [{"encrypted": "true"}],
				}],
			},
		),
	])

	count(enc001_test_policy_violations(plan)) == 0
}

# Launch-template string "true" is compliant.
test_enc001_launch_template_string_true_is_compliant if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_launch_template",
			"aws_launch_template.string_true",
			["create"],
			{
				"block_device_mappings": [{
					"ebs": [{"encrypted": "true"}],
				}],
			},
		),
	])

	count(enc001_test_policy_violations(plan)) == 0
}

# Unknown KMS metadata does not affect ENC-001.
test_enc001_unknown_kms_key_does_not_trigger_violation if {
	plan := enc001_test_make_plan([
		enc001_test_make_change_with_unknown(
			"aws_ebs_volume",
			"aws_ebs_volume.unknown_kms",
			["create"],
			{"encrypted": true},
			{"kms_key_id": true},
		),
	])

	count(enc001_test_policy_violations(plan)) == 0
}

# --------------------------------------------------
# Confirmed violations
# --------------------------------------------------

# Every supported resource path detects explicit false.
test_enc001_all_supported_paths_detect_explicit_false if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.false",
			["create"],
			{"encrypted": false},
		),
		enc001_test_make_change(
			"aws_instance",
			"aws_instance.root_false",
			["create"],
			{"root_block_device": [{"encrypted": false}]},
		),
		enc001_test_make_change(
			"aws_instance",
			"aws_instance.ebs_false",
			["create"],
			{"ebs_block_device": [{"encrypted": false}]},
		),
		enc001_test_make_change(
			"aws_launch_configuration",
			"aws_launch_configuration.root_false",
			["create"],
			{"root_block_device": [{"encrypted": false}]},
		),
		enc001_test_make_change(
			"aws_launch_configuration",
			"aws_launch_configuration.ebs_false",
			["create"],
			{"ebs_block_device": [{"encrypted": false}]},
		),
		enc001_test_make_change(
			"aws_launch_template",
			"aws_launch_template.false",
			["create"],
			{
				"block_device_mappings": [{
					"ebs": [{"encrypted": "false"}],
				}],
			},
		),
	])

	actual := enc001_test_policy_violations(plan)

	count(actual) == 6

	addresses := {
	violation.resource |
		some violation in actual
	}

	addresses == {
		"aws_ebs_volume.false",
		"aws_instance.root_false",
		"aws_instance.ebs_false",
		"aws_launch_configuration.root_false",
		"aws_launch_configuration.ebs_false",
		"aws_launch_template.false",
	}
}

# Explicit false produces a confirmed-violation message.
test_enc001_false_value_is_reported_as_confirmed if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.confirmed",
			["create"],
			{"encrypted": false},
		),
	])

	actual := enc001_test_policy_violations(plan)

	count(actual) == 1

	violation := actual[_]

	violation.message == "EBS encryption is explicitly disabled for the EBS volume."
	violation.remediation == "Set encrypted = true for the EBS volume in the affected resource configuration."
}

# --------------------------------------------------
# Indeterminate configurations
# --------------------------------------------------

# Unknown standalone EBS encryption value.
test_enc001_unknown_standalone_encryption_is_indeterminate if {
	plan := enc001_test_make_plan([
		enc001_test_make_change_with_unknown(
			"aws_ebs_volume",
			"aws_ebs_volume.unknown",
			["create"],
			{},
			{"encrypted": true},
		),
	])

	actual := enc001_test_policy_violations(plan)

	count(actual) == 1

	violation := actual[_]

	contains(violation.message, "unknown or absent")
}

# Null launch-template encryption value.
test_enc001_null_launch_template_encryption_is_indeterminate if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_launch_template",
			"aws_launch_template.null_value",
			["create"],
			{
				"block_device_mappings": [{
					"ebs": [{"encrypted": null}],
				}],
			},
		),
	])

	actual := enc001_test_policy_violations(plan)

	count(actual) == 1

	violation := actual[_]

	contains(violation.message, "unknown or absent")
}

# Missing encryption value without an unknown marker.
test_enc001_missing_encryption_value_is_indeterminate if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.missing",
			["create"],
			{},
		),
	])

	actual := enc001_test_policy_violations(plan)

	count(actual) == 1

	violation := actual[_]

	contains(violation.message, "unknown or absent")
}

# An unknown root device does not make an explicitly
# encrypted additional device non-compliant.
test_enc001_unknown_root_and_encrypted_additional_device if {
	plan := enc001_test_make_plan([
		enc001_test_make_change_with_unknown(
			"aws_instance",
			"aws_instance.mixed",
			["create"],
			{
				"root_block_device": [{}],
				"ebs_block_device": [{"encrypted": true}],
			},
			{
				"root_block_device": [{"encrypted": true}],
			},
		),
	])

	actual := enc001_test_policy_violations(plan)

	count(actual) == 1

	violation := actual[_]

	contains(violation.message, "root_block_device[0]")
}

# One explicitly unencrypted device and one unknown device
# must produce two independently classified findings.
test_enc001_multiple_devices_are_evaluated_independently if {
	plan := enc001_test_make_plan([
		enc001_test_make_change_with_unknown(
			"aws_instance",
			"aws_instance.multiple",
			["create"],
			{
				"ebs_block_device": [
					{"encrypted": false},
					{},
				],
			},
			{
				"ebs_block_device": [
					{},
					{"encrypted": true},
				],
			},
		),
	])

	actual := enc001_test_policy_violations(plan)

	count(actual) == 2

	messages := {
	violation.message |
		some violation in actual
	}

	messages == {
		"EBS encryption is explicitly disabled for ebs_block_device[0].",
		"EBS encryption is not explicitly enabled for ebs_block_device[1] because its planned value is unknown or absent.",
	}
}

# Explicit false takes precedence over an unknown marker
# for the same device.
test_enc001_explicit_false_takes_precedence_over_unknown_marker if {
	plan := enc001_test_make_plan([
		enc001_test_make_change_with_unknown(
			"aws_ebs_volume",
			"aws_ebs_volume.false_and_unknown",
			["create"],
			{"encrypted": false},
			{"encrypted": true},
		),
	])

	actual := enc001_test_policy_violations(plan)

	count(actual) == 1

	violation := actual[_]

	violation.message == "EBS encryption is explicitly disabled for the EBS volume."
}

# --------------------------------------------------
# Lifecycle behavior
# --------------------------------------------------

# Create actions are evaluated.
test_enc001_create_action_is_evaluated if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.create",
			["create"],
			{"encrypted": false},
		),
	])

	count(enc001_test_policy_violations(plan)) == 1
}

# In-place update actions are evaluated.
test_enc001_update_action_is_evaluated if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.update",
			["update"],
			{"encrypted": false},
		),
	])

	count(enc001_test_policy_violations(plan)) == 1
}

# Delete-then-create replacement is evaluated.
test_enc001_delete_create_replacement_is_evaluated if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.replace_delete_create",
			["delete", "create"],
			{"encrypted": false},
		),
	])

	count(enc001_test_policy_violations(plan)) == 1
}

# Create-then-delete replacement is evaluated.
test_enc001_create_delete_replacement_is_evaluated if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.replace_create_delete",
			["create", "delete"],
			{"encrypted": false},
		),
	])

	count(enc001_test_policy_violations(plan)) == 1
}

# Delete-only changes are ignored.
test_enc001_delete_only_action_is_ignored if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.delete",
			["delete"],
			{"encrypted": false},
		),
	])

	count(enc001_test_policy_violations(plan)) == 0
}

# No-op changes are ignored.
test_enc001_noop_action_is_ignored if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.noop",
			["no-op"],
			{"encrypted": false},
		),
	])

	count(enc001_test_policy_violations(plan)) == 0
}

# --------------------------------------------------
# Violation contract
# --------------------------------------------------

# Every finding contains exactly the seven canonical fields.
test_enc001_violation_has_exactly_seven_canonical_fields if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.contract",
			["create"],
			{"encrypted": false},
		),
	])

	actual := enc001_test_policy_violations(plan)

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

	violation.policy_id == "AWS-ENC-001"
	violation.title == "EBS Encryption Enforcement"
	violation.severity == "HIGH"
	violation.category == "ENCRYPTION"
	violation.resource == "aws_ebs_volume.contract"
}

# The Conftest adapter exposes msg without changing
# the canonical violation fields.
test_enc001_conftest_adapter_exposes_message if {
	plan := enc001_test_make_plan([
		enc001_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.adapter",
			["create"],
			{"encrypted": false},
		),
	])

	denials := enc001_test_denials(plan)

	count(denials) == 1

	denial := denials[_]

	denial.msg == denial.message
	denial.policy_id == "AWS-ENC-001"
}
