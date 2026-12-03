package main

import rego.v1

# --------------------------------------------------
# Test helpers
# --------------------------------------------------

gov002_test_resource(resource_type, actions, after, after_unknown) := {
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

gov002_test_plan(resource_changes) := {
	"resource_changes": resource_changes,
}

gov002_test_findings(plan) := {v |
	some v in data.main.violations with input as plan
	v.policy_id == "AWS-GOV-002"
}

# --------------------------------------------------
# Compliant naming
# --------------------------------------------------

test_gov002_valid_names_pass_for_all_supported_resources if {
	cases := [
		{
			"type": "aws_ebs_volume",
			"after": {"tags": {"Name": "payments-data"}},
		},
		{
			"type": "aws_instance",
			"after": {"tags": {"Name": "payments-api"}},
		},
		{
			"type": "aws_launch_template",
			"after": {"name": "payments-worker"},
		},
		{
			"type": "aws_s3_bucket",
			"after": {"bucket": "payments-prod-data"},
		},
		{
			"type": "aws_db_instance",
			"after": {"identifier": "payments-database"},
		},
		{
			"type": "aws_rds_cluster",
			"after": {"cluster_identifier": "payments-cluster"},
		},
		{
			"type": "aws_security_group",
			"after": {"name": "payments-app-sg"},
		},
	]

	every c in cases {
		rc := gov002_test_resource(
			c.type,
			["create"],
			c.after,
			{},
		)

		plan := gov002_test_plan([rc])

		count(gov002_test_findings(plan)) == 0
	}
}

test_gov002_valid_generated_name_prefix_passes if {
	rc := gov002_test_resource(
		"aws_launch_template",
		["create"],
		{
			"name": null,
			"name_prefix": "payments-worker-",
		},
		{"name": true},
	)

	plan := gov002_test_plan([rc])

	count(gov002_test_findings(plan)) == 0
}

test_gov002_prefix_without_trailing_hyphen_passes if {
	rc := gov002_test_resource(
		"aws_security_group",
		["create"],
		{
			"name": null,
			"name_prefix": "payments",
		},
		{"name": true},
	)

	plan := gov002_test_plan([rc])

	count(gov002_test_findings(plan)) == 0
}

# --------------------------------------------------
# Confirmed naming violations
# --------------------------------------------------

test_gov002_invalid_name_format_is_denied if {
	rc := gov002_test_resource(
		"aws_s3_bucket",
		["create"],
		{"bucket": "Payments_Prod_API"},
		{},
	)

	plan := gov002_test_plan([rc])
	findings := gov002_test_findings(plan)

	count(findings) == 1

	some v in findings
	contains(v.message, "Payments_Prod_API")
	contains(v.message, "lowercase kebab-case")
}

test_gov002_consecutive_hyphens_are_denied if {
	rc := gov002_test_resource(
		"aws_db_instance",
		["create"],
		{"identifier": "payments--database"},
		{},
	)

	plan := gov002_test_plan([rc])

	count(gov002_test_findings(plan)) == 1
}

test_gov002_leading_or_trailing_hyphen_in_full_name_is_denied if {
	leading_rc := gov002_test_resource(
		"aws_s3_bucket",
		["create"],
		{"bucket": "-payments"},
		{},
	)

	trailing_rc := gov002_test_resource(
		"aws_db_instance",
		["create"],
		{"identifier": "payments-"},
		{},
	)

	plan := gov002_test_plan([leading_rc, trailing_rc])

	count(gov002_test_findings(plan)) == 2
}

test_gov002_invalid_prefix_is_denied if {
	rc := gov002_test_resource(
		"aws_launch_template",
		["create"],
		{
			"name": null,
			"name_prefix": "Payments_Worker",
		},
		{"name": true},
	)

	plan := gov002_test_plan([rc])
	findings := gov002_test_findings(plan)

	count(findings) == 1

	some v in findings
	contains(v.message, "Payments_Worker")
	contains(v.message, "prefix")
}

test_gov002_missing_name_configuration_is_denied if {
	rc := gov002_test_resource(
		"aws_s3_bucket",
		["create"],
		{
			"bucket": null,
			"bucket_prefix": null,
		},
		{},
	)

	plan := gov002_test_plan([rc])
	findings := gov002_test_findings(plan)

	count(findings) == 1

	some v in findings
	contains(v.message, "No explicit resource name")
}

# --------------------------------------------------
# Unknown-value handling
# --------------------------------------------------

test_gov002_unknown_generated_name_uses_known_prefix if {
	rc := gov002_test_resource(
		"aws_launch_template",
		["create"],
		{
			"name": null,
			"name_prefix": "payments-worker-",
		},
		{"name": true},
	)

	plan := gov002_test_plan([rc])

	count(gov002_test_findings(plan)) == 0
}

test_gov002_unknown_name_and_prefix_are_indeterminate if {
	rc := gov002_test_resource(
		"aws_launch_template",
		["create"],
		{
			"name": null,
			"name_prefix": null,
		},
		{
			"name": true,
			"name_prefix": true,
		},
	)

	plan := gov002_test_plan([rc])
	findings := gov002_test_findings(plan)

	count(findings) == 1

	some v in findings
	contains(v.message, "cannot be determined")
	contains(v.remediation, "known")
}

test_gov002_unknown_ec2_name_tag_is_indeterminate if {
	rc := gov002_test_resource(
		"aws_instance",
		["create"],
		{"tags": {}},
		{"tags": {"Name": true}},
	)

	plan := gov002_test_plan([rc])
	findings := gov002_test_findings(plan)

	count(findings) == 1

	some v in findings
	contains(v.message, "cannot be determined")
}

test_gov002_entirely_unknown_ec2_tag_map_is_indeterminate if {
	rc := gov002_test_resource(
		"aws_instance",
		["create"],
		{"tags": {}},
		{"tags": true},
	)

	plan := gov002_test_plan([rc])

	count(gov002_test_findings(plan)) == 1
}

# --------------------------------------------------
# Lifecycle handling
# --------------------------------------------------

test_gov002_update_evaluates_planned_name if {
	rc := gov002_test_resource(
		"aws_s3_bucket",
		["update"],
		{"bucket": "Payments_API"},
		{},
	)

	plan := gov002_test_plan([rc])

	count(gov002_test_findings(plan)) == 1
}

test_gov002_replacement_evaluates_new_name if {
	rc := gov002_test_resource(
		"aws_s3_bucket",
		["delete", "create"],
		{"bucket": "Payments_API"},
		{},
	)

	plan := gov002_test_plan([rc])

	count(gov002_test_findings(plan)) == 1
}

test_gov002_create_delete_replacement_is_evaluated if {
	rc := gov002_test_resource(
		"aws_s3_bucket",
		["create", "delete"],
		{"bucket": "Payments_API"},
		{},
	)

	plan := gov002_test_plan([rc])

	count(gov002_test_findings(plan)) == 1
}

test_gov002_delete_noop_and_read_are_ignored if {
	delete_rc := gov002_test_resource(
		"aws_s3_bucket",
		["delete"],
		{"bucket": "Payments_API"},
		{},
	)

	noop_rc := gov002_test_resource(
		"aws_s3_bucket",
		["no-op"],
		{"bucket": "Payments_API"},
		{},
	)

	read_rc := gov002_test_resource(
		"aws_s3_bucket",
		["read"],
		{"bucket": "Payments_API"},
		{},
	)

	plan := gov002_test_plan([delete_rc, noop_rc, read_rc])

	count(gov002_test_findings(plan)) == 0
}

# --------------------------------------------------
# Violation contract and adapter
# --------------------------------------------------

test_gov002_violation_contract_has_exactly_seven_fields if {
	rc := gov002_test_resource(
		"aws_s3_bucket",
		["create"],
		{"bucket": "Payments_Prod_API"},
		{},
	)

	plan := gov002_test_plan([rc])
	findings := gov002_test_findings(plan)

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

		v.policy_id == "AWS-GOV-002"
		v.title == "Resource Naming Convention"
		v.severity == "LOW"
		v.category == "GOVERNANCE"
		v.resource == "aws_s3_bucket.test"
		v.message != ""
		v.remediation != ""
	}
}

test_gov002_conftest_adapter_adds_msg if {
	rc := gov002_test_resource(
		"aws_s3_bucket",
		["create"],
		{"bucket": "Payments_Prod_API"},
		{},
	)

	plan := gov002_test_plan([rc])

	some denial in data.main.deny with input as plan

	denial.policy_id == "AWS-GOV-002"
	denial.msg == denial.message
	count(object.keys(denial)) == 8
}
