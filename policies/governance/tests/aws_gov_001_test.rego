package main

import rego.v1

# --------------------------------------------------
# Test helpers
# --------------------------------------------------

gov001_test_resource(resource_type, actions, after, after_unknown) := {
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

gov001_test_plan(resource_changes) := {
	"resource_changes": resource_changes,
}

gov001_test_findings(plan) := {v |
	some v in data.main.violations with input as plan
	v.policy_id == "AWS-GOV-001"
}

# --------------------------------------------------
# Compliant configuration
# --------------------------------------------------

test_gov001_all_required_tags_present if {
	rc := gov001_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {
			"Environment": "dev",
			"Owner": "platform",
			"Project": "payments",
		}},
		{},
	)

	plan := gov001_test_plan([rc])

	count(gov001_test_findings(plan)) == 0
}

# --------------------------------------------------
# Confirmed missing tags
# --------------------------------------------------

test_gov001_each_missing_tag_produces_a_finding if {
	rc := gov001_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {"Environment": "dev"}},
		{},
	)

	plan := gov001_test_plan([rc])
	findings := gov001_test_findings(plan)

	count(findings) == 2

	"Owner" in {split(v.message, "'")[1] | some v in findings}
	"Project" in {split(v.message, "'")[1] | some v in findings}

	every v in findings {
		v.resource == "aws_s3_bucket.test"
	}
}

test_gov001_tag_names_are_case_sensitive if {
	rc := gov001_test_resource(
		"aws_instance",
		["create"],
		{"tags": {
			"environment": "dev",
			"owner": "platform",
			"project": "payments",
		}},
		{},
	)

	plan := gov001_test_plan([rc])

	count(gov001_test_findings(plan)) == 3
}

# --------------------------------------------------
# Unknown-value handling
# --------------------------------------------------

test_gov001_entirely_unknown_tag_map_is_indeterminate if {
	rc := gov001_test_resource(
		"aws_instance",
		["create"],
		{"tags": {}},
		{"tags": true},
	)

	plan := gov001_test_plan([rc])
	findings := gov001_test_findings(plan)

	count(findings) == 3

	every v in findings {
		contains(v.message, "cannot be verified")
		contains(v.remediation, "explicitly determined")
	}
}

test_gov001_known_tags_and_unknown_owner_are_evaluated_independently if {
	rc := gov001_test_resource(
		"aws_instance",
		["create"],
		{"tags": {
			"Environment": "dev",
			"Owner": null,
			"Project": "payments",
		}},
		{"tags": {"Owner": true}},
	)

	plan := gov001_test_plan([rc])

	# GOV-001 checks key presence, which is known.
	count(gov001_test_findings(plan)) == 0

	# GOV-004 owns unknown mandatory tag values.
	gov004_findings := {
	v |
		some v in data.main.violations with input as plan
		v.policy_id == "AWS-GOV-004"
	}

	count(gov004_findings) == 1

	some v in gov004_findings
	contains(v.message, "Owner")
	contains(v.message, "unknown at plan time")
}

# --------------------------------------------------
# Lifecycle handling
# --------------------------------------------------

test_gov001_update_evaluates_planned_tags if {
	rc := gov001_test_resource(
		"aws_s3_bucket",
		["update"],
		{"tags": {"Environment": "dev"}},
		{},
	)

	plan := gov001_test_plan([rc])

	count(gov001_test_findings(plan)) == 2
}

test_gov001_replacement_evaluates_new_configuration if {
	rc := gov001_test_resource(
		"aws_s3_bucket",
		["delete", "create"],
		{"tags": {"Environment": "dev"}},
		{},
	)

	plan := gov001_test_plan([rc])

	count(gov001_test_findings(plan)) == 2
}

test_gov001_create_delete_replacement_is_evaluated if {
	rc := gov001_test_resource(
		"aws_s3_bucket",
		["create", "delete"],
		{"tags": {"Environment": "dev"}},
		{},
	)

	plan := gov001_test_plan([rc])

	count(gov001_test_findings(plan)) == 2
}

test_gov001_delete_noop_and_read_are_ignored if {
	delete_rc := gov001_test_resource(
		"aws_s3_bucket",
		["delete"],
		{"tags": {}},
		{},
	)

	noop_rc := gov001_test_resource(
		"aws_instance",
		["no-op"],
		{"tags": {}},
		{},
	)

	read_rc := gov001_test_resource(
		"aws_ebs_volume",
		["read"],
		{"tags": {}},
		{},
	)

	plan := gov001_test_plan([delete_rc, noop_rc, read_rc])

	count(gov001_test_findings(plan)) == 0
}

# --------------------------------------------------
# Violation contract
# --------------------------------------------------

test_gov001_violation_contract_has_exactly_seven_fields if {
	rc := gov001_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {}},
		{},
	)

	plan := gov001_test_plan([rc])
	findings := gov001_test_findings(plan)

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

		v.policy_id == "AWS-GOV-001"
		v.title == "Mandatory Resource Tags"
		v.severity == "MEDIUM"
		v.category == "GOVERNANCE"
		is_string(v.resource)
		is_string(v.message)
		v.message != ""
		is_string(v.remediation)
		v.remediation != ""
	}
}

test_gov001_conftest_adapter_adds_msg_without_changing_contract if {
	rc := gov001_test_resource(
		"aws_s3_bucket",
		["create"],
		{"tags": {}},
		{},
	)

	plan := gov001_test_plan([rc])

	some denial in data.main.deny with input as plan

	denial.policy_id == "AWS-GOV-001"
	denial.msg == denial.message
	count(object.keys(denial)) == 8
}
