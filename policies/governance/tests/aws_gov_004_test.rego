package main

import rego.v1

# --------------------------------------------------
# Test helpers
# --------------------------------------------------

gov004_test_resource(resource_type, actions, after, after_unknown) := {
	"address": sprintf("%s.test", [resource_type]),
	"mode": "managed",
	"type": resource_type,
	"name": "test",
	"change": {
		"actions": actions,
		"after": after,
		"after_unknown": after_unknown,
	},
}

gov004_test_plan(resource_changes) := {
	"resource_changes": resource_changes,
}

gov004_test_findings(plan) := {v |
	some v in data.main.violations with input as plan
	v.policy_id == "AWS-GOV-004"
}

# --------------------------------------------------
# Compliant configuration
# --------------------------------------------------

test_gov004_nonempty_mandatory_values_pass if {
	rc := gov004_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {
			"Environment": "dev",
			"Owner": "platform",
			"Project": "payments",
		}},
		{},
	)

	plan := gov004_test_plan([rc])

	count(gov004_test_findings(plan)) == 0
}

# --------------------------------------------------
# Confirmed invalid values
# --------------------------------------------------

test_gov004_empty_string_is_denied if {
	rc := gov004_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {
			"Environment": "dev",
			"Owner": "",
			"Project": "payments",
		}},
		{},
	)

	plan := gov004_test_plan([rc])
	findings := gov004_test_findings(plan)

	count(findings) == 1

	some v in findings
	contains(v.message, "Owner")
	contains(v.message, "empty")
}

test_gov004_whitespace_only_value_is_denied if {
	rc := gov004_test_resource(
		"aws_instance",
		["create"],
		{"tags": {
			"Environment": "dev",
			"Owner": "   \t\n ",
			"Project": "payments",
		}},
		{},
	)

	plan := gov004_test_plan([rc])
	findings := gov004_test_findings(plan)

	count(findings) == 1

	some v in findings
	contains(v.message, "Owner")
	contains(v.message, "whitespace-only")
}

test_gov004_multiple_invalid_values_produce_separate_findings if {
	rc := gov004_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {
			"Environment": "",
			"Owner": " ",
			"Project": "",
		}},
		{},
	)

	plan := gov004_test_plan([rc])

	count(gov004_test_findings(plan)) == 3
}

test_gov004_known_null_value_is_denied if {
	rc := gov004_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {
			"Environment": "dev",
			"Owner": null,
			"Project": "payments",
		}},
		{},
	)

	plan := gov004_test_plan([rc])
	findings := gov004_test_findings(plan)

	count(findings) == 1

	some v in findings
	contains(v.message, "null or invalid")
}

# --------------------------------------------------
# Separation from other policies
# --------------------------------------------------

test_gov004_missing_tag_is_not_its_responsibility if {
	rc := gov004_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {
			"Environment": "dev",
			"Owner": "platform",
		}},
		{},
	)

	plan := gov004_test_plan([rc])

	count(gov004_test_findings(plan)) == 0
}

# --------------------------------------------------
# Unknown-value handling
# --------------------------------------------------

test_gov004_entirely_unknown_tag_map_is_indeterminate if {
	rc := gov004_test_resource(
		"aws_instance",
		["create"],
		{"tags": {}},
		{"tags": true},
	)

	plan := gov004_test_plan([rc])
	findings := gov004_test_findings(plan)

	count(findings) == 3

	every v in findings {
		contains(v.message, "cannot be validated")
	}
}

test_gov004_unknown_owner_value_is_indeterminate if {
	rc := gov004_test_resource(
		"aws_instance",
		["create"],
		{"tags": {
			"Environment": "dev",
			"Owner": null,
			"Project": "payments",
		}},
		{"tags": {"Owner": true}},
	)

	plan := gov004_test_plan([rc])
	findings := gov004_test_findings(plan)

	count(findings) == 1

	some v in findings
	contains(v.message, "Owner")
	contains(v.message, "unknown at plan time")
}

test_gov004_known_values_are_checked_when_another_value_is_unknown if {
	rc := gov004_test_resource(
		"aws_instance",
		["create"],
		{"tags": {
			"Environment": "dev",
			"Owner": "",
			"Project": "payments",
		}},
		{"tags": {"Project": true}},
	)

	plan := gov004_test_plan([rc])
	findings := gov004_test_findings(plan)

	count(findings) == 1

	some v in findings
	contains(v.message, "Owner")
	contains(v.message, "empty")
}

# --------------------------------------------------
# Lifecycle handling
# --------------------------------------------------

test_gov004_update_evaluates_planned_values if {
	rc := gov004_test_resource(
		"aws_s3_bucket",
		["update"],
		{"tags": {
			"Environment": "dev",
			"Owner": "",
			"Project": "payments",
		}},
		{},
	)

	plan := gov004_test_plan([rc])

	count(gov004_test_findings(plan)) == 1
}

test_gov004_replacement_evaluates_planned_values if {
	rc := gov004_test_resource(
		"aws_s3_bucket",
		["delete", "create"],
		{"tags": {
			"Environment": "dev",
			"Owner": "",
			"Project": "payments",
		}},
		{},
	)

	plan := gov004_test_plan([rc])

	count(gov004_test_findings(plan)) == 1
}

test_gov004_delete_noop_and_read_are_ignored if {
	delete_rc := gov004_test_resource(
		"aws_s3_bucket",
		["delete"],
		{"tags": {"Owner": ""}},
		{},
	)

	noop_rc := gov004_test_resource(
		"aws_instance",
		["no-op"],
		{"tags": {"Owner": ""}},
		{},
	)

	read_rc := gov004_test_resource(
		"aws_ebs_volume",
		["read"],
		{"tags": {"Owner": ""}},
		{},
	)

	plan := gov004_test_plan([delete_rc, noop_rc, read_rc])

	count(gov004_test_findings(plan)) == 0
}

# --------------------------------------------------
# Violation contract and adapter
# --------------------------------------------------

test_gov004_violation_contract_has_exactly_seven_fields if {
	rc := gov004_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {"Environment": "", "Owner": " ", "Project": ""}},
		{},
	)

	plan := gov004_test_plan([rc])
	findings := gov004_test_findings(plan)

	count(findings) == 3

	every v in findings {
		count(object.keys(v)) == 7
		"policy_id" in object.keys(v)
		"title" in object.keys(v)
		"severity" in object.keys(v)
		"category" in object.keys(v)
		"resource" in object.keys(v)
		"message" in object.keys(v)
		"remediation" in object.keys(v)
		not "status" in object.keys(v)

		v.policy_id == "AWS-GOV-004"
		v.title == "Mandatory Tag Value Validation"
		v.severity == "MEDIUM"
		v.category == "GOVERNANCE"
		v.resource == "aws_s3_bucket.test"
		v.message != ""
		v.remediation != ""
	}
}

test_gov004_conftest_adapter_adds_msg if {
	rc := gov004_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {"Environment": "", "Owner": "platform", "Project": "payments"}},
		{},
	)

	plan := gov004_test_plan([rc])

	some denial in data.main.deny with input as plan

	denial.policy_id == "AWS-GOV-004"
	denial.msg == denial.message
	count(object.keys(denial)) == 8
}
