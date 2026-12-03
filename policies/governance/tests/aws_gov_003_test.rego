package main

import rego.v1

# --------------------------------------------------
# Test helpers
# --------------------------------------------------

gov003_test_resource(resource_type, actions, after, after_unknown) := {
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

gov003_test_plan(resource_changes) := {
	"resource_changes": resource_changes,
}

gov003_test_findings(plan) := {v |
	some v in data.main.violations with input as plan
	v.policy_id == "AWS-GOV-003"
}

# --------------------------------------------------
# Approved values
# --------------------------------------------------

test_gov003_all_approved_environment_values_pass if {
	values := {"dev", "staging", "prod"}

	every value in values {
		rc := gov003_test_resource(
			"aws_s3_bucket",
			["create"],
			{"tags": {"Environment": value}},
			{},
		)

		plan := gov003_test_plan([rc])

		count(gov003_test_findings(plan)) == 0
	}
}

# --------------------------------------------------
# Confirmed unapproved values
# --------------------------------------------------

test_gov003_unapproved_environment_value_is_denied if {
	rc := gov003_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {"Environment": "development"}},
		{},
	)

	plan := gov003_test_plan([rc])
	findings := gov003_test_findings(plan)

	count(findings) == 1

	some v in findings
	v.policy_id == "AWS-GOV-003"
	contains(v.message, "development")
	contains(v.message, "dev, staging, prod")
}

test_gov003_environment_values_are_case_sensitive if {
	values := {"DEV", "Staging", "Production", "PROD"}

	every value in values {
		rc := gov003_test_resource(
			"aws_instance",
			["create"],
			{"tags": {"Environment": value}},
			{},
		)

		plan := gov003_test_plan([rc])

		count(gov003_test_findings(plan)) == 1
	}
}

test_gov003_unapproved_value_with_surrounding_whitespace_is_denied if {
	rc := gov003_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {"Environment": " dev "}},
		{},
	)

	plan := gov003_test_plan([rc])

	count(gov003_test_findings(plan)) == 1
}

# --------------------------------------------------
# Separation from other policies
# --------------------------------------------------

test_gov003_missing_environment_is_not_its_responsibility if {
	rc := gov003_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {"Owner": "platform", "Project": "payments"}},
		{},
	)

	plan := gov003_test_plan([rc])

	count(gov003_test_findings(plan)) == 0
}

test_gov003_blank_environment_is_not_its_responsibility if {
	rc := gov003_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {"Environment": "   "}},
		{},
	)

	plan := gov003_test_plan([rc])

	count(gov003_test_findings(plan)) == 0
}

# --------------------------------------------------
# Unknown-value handling
# --------------------------------------------------

test_gov003_entirely_unknown_tag_map_is_indeterminate if {
	rc := gov003_test_resource(
		"aws_instance",
		["create"],
		{"tags": {}},
		{"tags": true},
	)

	plan := gov003_test_plan([rc])
	findings := gov003_test_findings(plan)

	count(findings) == 1

	some v in findings
	contains(v.message, "tag map is unknown")
}

test_gov003_unknown_environment_value_is_indeterminate if {
	rc := gov003_test_resource(
		"aws_instance",
		["create"],
		{"tags": {"Environment": null}},
		{"tags": {"Environment": true}},
	)

	plan := gov003_test_plan([rc])
	findings := gov003_test_findings(plan)

	count(findings) == 1

	some v in findings
	contains(v.message, "value is unknown")
}

test_gov003_known_environment_is_evaluated_when_other_tag_is_unknown if {
	rc := gov003_test_resource(
		"aws_instance",
		["create"],
		{"tags": {
			"Environment": "development",
			"Owner": null,
			"Project": "payments",
		}},
		{"tags": {"Owner": true}},
	)

	plan := gov003_test_plan([rc])
	findings := gov003_test_findings(plan)

	count(findings) == 1

	some v in findings
	contains(v.message, "development")
}

# --------------------------------------------------
# Lifecycle handling
# --------------------------------------------------

test_gov003_update_evaluates_planned_environment if {
	rc := gov003_test_resource(
		"aws_s3_bucket",
		["update"],
		{"tags": {"Environment": "development"}},
		{},
	)

	plan := gov003_test_plan([rc])

	count(gov003_test_findings(plan)) == 1
}

test_gov003_replacement_evaluates_planned_environment if {
	rc := gov003_test_resource(
		"aws_s3_bucket",
		["delete", "create"],
		{"tags": {"Environment": "development"}},
		{},
	)

	plan := gov003_test_plan([rc])

	count(gov003_test_findings(plan)) == 1
}

test_gov003_create_delete_replacement_is_evaluated if {
	rc := gov003_test_resource(
		"aws_s3_bucket",
		["create", "delete"],
		{"tags": {"Environment": "development"}},
		{},
	)

	plan := gov003_test_plan([rc])

	count(gov003_test_findings(plan)) == 1
}

test_gov003_delete_noop_and_read_are_ignored if {
	delete_rc := gov003_test_resource(
		"aws_s3_bucket",
		["delete"],
		{"tags": {"Environment": "development"}},
		{},
	)

	noop_rc := gov003_test_resource(
		"aws_instance",
		["no-op"],
		{"tags": {"Environment": "development"}},
		{},
	)

	read_rc := gov003_test_resource(
		"aws_ebs_volume",
		["read"],
		{"tags": {"Environment": "development"}},
		{},
	)

	plan := gov003_test_plan([delete_rc, noop_rc, read_rc])

	count(gov003_test_findings(plan)) == 0
}

# --------------------------------------------------
# Violation contract and adapter
# --------------------------------------------------

test_gov003_violation_contract_has_exactly_seven_fields if {
	rc := gov003_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {"Environment": "development"}},
		{},
	)

	plan := gov003_test_plan([rc])
	findings := gov003_test_findings(plan)

	count(findings) == 1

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

		v.policy_id == "AWS-GOV-003"
		v.title == "Approved Environment Values"
		v.severity == "MEDIUM"
		v.category == "GOVERNANCE"
		v.resource == "aws_s3_bucket.test"
		v.message != ""
		v.remediation != ""
	}
}

test_gov003_conftest_adapter_adds_msg if {
	rc := gov003_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {"Environment": "development"}},
		{},
	)

	plan := gov003_test_plan([rc])

	some denial in data.main.deny with input as plan

	denial.policy_id == "AWS-GOV-003"
	denial.msg == denial.message
	count(object.keys(denial)) == 8
}
