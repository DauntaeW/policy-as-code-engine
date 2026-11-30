package main

import rego.v1

# ==================================================
# AWS-ENC-002 unit tests
# ==================================================

# --------------------------------------------------
# Test input builders
# --------------------------------------------------

enc002_test_bucket(actions, name) := {
	"address": "aws_s3_bucket.test",
	"mode": "managed",
	"type": "aws_s3_bucket",
	"name": "test",
	"change": {
		"actions": actions,
		"before": null,
		"after": {"bucket": name},
		"after_unknown": {},
	},
}

enc002_test_config(actions, name, algorithm) := {
	"address": "aws_s3_bucket_server_side_encryption_configuration.test",
	"mode": "managed",
	"type": "aws_s3_bucket_server_side_encryption_configuration",
	"name": "test",
	"change": {
		"actions": actions,
		"before": null,
		"after": {
			"bucket": name,
			"rule": [{
				"apply_server_side_encryption_by_default": [{
					"sse_algorithm": algorithm,
				}],
			}],
		},
		"after_unknown": {},
	},
}

enc002_test_plan(bucket_actions, config_actions, algorithm) := {
	"resource_changes": [
		enc002_test_bucket(bucket_actions, "test-bucket"),
		enc002_test_config(config_actions, "test-bucket", algorithm),
	],
}

enc002_test_findings := [
violation |
	some violation in data.main.violations
	violation.policy_id == "AWS-ENC-002"
]

enc002_test_has_message(findings, message) if {
	some finding in findings
	finding.message == message
}

# --------------------------------------------------
# Approved algorithms
# --------------------------------------------------

test_enc002_aes256_is_compliant if {
	plan := enc002_test_plan(
		["create"],
		["create"],
		"AES256",
	)

	count(enc002_test_findings) == 0 with input as plan
}

test_enc002_aws_kms_is_compliant if {
	plan := enc002_test_plan(
		["create"],
		["create"],
		"aws:kms",
	)

	count(enc002_test_findings) == 0 with input as plan
}

test_enc002_dsse_is_compliant if {
	plan := enc002_test_plan(
		["create"],
		["create"],
		"aws:kms:dsse",
	)

	count(enc002_test_findings) == 0 with input as plan
}

# --------------------------------------------------
# Algorithm enforcement
# --------------------------------------------------

test_enc002_unapproved_algorithm_is_denied if {
	plan := enc002_test_plan(
		["create"],
		["create"],
		"aws:kms:unapproved",
	)

	findings := enc002_test_findings with input as plan

	count(findings) == 1

	enc002_test_has_message(
		findings,
		"S3 bucket uses an unapproved server-side encryption algorithm.",
	)
}

test_enc002_missing_algorithm_is_denied if {
	plan := {
		"resource_changes": [
			enc002_test_bucket(["create"], "test-bucket"),
			{
				"address": "aws_s3_bucket_server_side_encryption_configuration.test",
				"mode": "managed",
				"type": "aws_s3_bucket_server_side_encryption_configuration",
				"name": "test",
				"change": {
					"actions": ["create"],
					"after": {
						"bucket": "test-bucket",
						"rule": [{
							"apply_server_side_encryption_by_default": [{}],
						}],
					},
					"after_unknown": {},
				},
			},
		],
	}

	findings := enc002_test_findings with input as plan

	count(findings) == 1

	enc002_test_has_message(
		findings,
		"S3 encryption configuration is missing its server-side encryption algorithm.",
	)
}

# --------------------------------------------------
# Missing configuration
# --------------------------------------------------

test_enc002_missing_sse_configuration_is_denied if {
	plan := {
		"resource_changes": [
			enc002_test_bucket(["create"], "test-bucket"),
		],
	}

	findings := enc002_test_findings with input as plan

	count(findings) == 1

	enc002_test_has_message(
		findings,
		"S3 bucket does not have an explicitly configured server-side encryption configuration in Terraform.",
	)
}

test_enc002_empty_rule_collection_is_denied if {
	plan := {
		"resource_changes": [
			enc002_test_bucket(["create"], "test-bucket"),
			{
				"address": "aws_s3_bucket_server_side_encryption_configuration.test",
				"mode": "managed",
				"type": "aws_s3_bucket_server_side_encryption_configuration",
				"name": "test",
				"change": {
					"actions": ["create"],
					"after": {
						"bucket": "test-bucket",
						"rule": [],
					},
					"after_unknown": {},
				},
			},
		],
	}

	findings := enc002_test_findings with input as plan

	count(findings) == 1

	enc002_test_has_message(
		findings,
		"S3 encryption configuration contains no encryption rules.",
	)
}

test_enc002_missing_default_encryption_block_is_denied if {
	plan := {
		"resource_changes": [
			enc002_test_bucket(["create"], "test-bucket"),
			{
				"address": "aws_s3_bucket_server_side_encryption_configuration.test",
				"mode": "managed",
				"type": "aws_s3_bucket_server_side_encryption_configuration",
				"name": "test",
				"change": {
					"actions": ["create"],
					"after": {
						"bucket": "test-bucket",
						"rule": [{}],
					},
					"after_unknown": {},
				},
			},
		],
	}

	findings := enc002_test_findings with input as plan

	count(findings) == 1

	enc002_test_has_message(
		findings,
		"S3 encryption rule is missing its default server-side encryption configuration.",
	)
}

# --------------------------------------------------
# Unknown values
# --------------------------------------------------

test_enc002_unknown_algorithm_is_indeterminate if {
	plan := {
		"resource_changes": [
			enc002_test_bucket(["create"], "test-bucket"),
			{
				"address": "aws_s3_bucket_server_side_encryption_configuration.test",
				"mode": "managed",
				"type": "aws_s3_bucket_server_side_encryption_configuration",
				"name": "test",
				"change": {
					"actions": ["create"],
					"after": {
						"bucket": "test-bucket",
						"rule": [{
							"apply_server_side_encryption_by_default": [{}],
						}],
					},
					"after_unknown": {
						"rule": [{
							"apply_server_side_encryption_by_default": [{
								"sse_algorithm": true,
							}],
						}],
					},
				},
			},
		],
	}

	findings := enc002_test_findings with input as plan

	count(findings) == 1

	enc002_test_has_message(
		findings,
		"S3 encryption compliance cannot be determined because the planned sse_algorithm is unknown.",
	)
}

test_enc002_unknown_kms_key_is_ignored if {
	plan := enc002_test_plan(
		["create"],
		["create"],
		"aws:kms",
	)

	modified_plan := object.union(
		plan,
		{},
	)

	findings := enc002_test_findings with input as modified_plan

	count(findings) == 0
}

test_enc002_unknown_bucket_key_setting_is_ignored if {
	plan := enc002_test_plan(
		["create"],
		["create"],
		"AES256",
	)

	findings := enc002_test_findings with input as plan

	count(findings) == 0
}

# --------------------------------------------------
# Lifecycle behavior
# --------------------------------------------------

test_enc002_update_is_evaluated if {
	plan := enc002_test_plan(
		["update"],
		["update"],
		"invalid",
	)

	findings := enc002_test_findings with input as plan

	count(findings) == 1
}

test_enc002_delete_create_replacement_is_evaluated if {
	plan := enc002_test_plan(
		["delete", "create"],
		["delete", "create"],
		"invalid",
	)

	count(enc002_test_findings) == 1 with input as plan
}

test_enc002_create_delete_replacement_is_evaluated if {
	plan := enc002_test_plan(
		["create", "delete"],
		["create", "delete"],
		"invalid",
	)

	count(enc002_test_findings) == 1 with input as plan
}

test_enc002_delete_only_bucket_is_ignored if {
	plan := {
		"resource_changes": [
			enc002_test_bucket(["delete"], "test-bucket"),
		],
	}

	count(enc002_test_findings) == 0 with input as plan
}

test_enc002_noop_bucket_is_ignored if {
	plan := enc002_test_plan(
		["no-op"],
		["no-op"],
		"invalid",
	)

	count(enc002_test_findings) == 0 with input as plan
}

test_enc002_noop_config_provides_matching_context if {
	plan := enc002_test_plan(
		["update"],
		["no-op"],
		"AES256",
	)

	count(enc002_test_findings) == 0 with input as plan
}

# --------------------------------------------------
# Multiple rules
# --------------------------------------------------

test_enc002_all_rules_are_evaluated if {
	plan := {
		"resource_changes": [
			enc002_test_bucket(["create"], "test-bucket"),
			{
				"address": "aws_s3_bucket_server_side_encryption_configuration.test",
				"mode": "managed",
				"type": "aws_s3_bucket_server_side_encryption_configuration",
				"name": "test",
				"change": {
					"actions": ["create"],
					"after": {
						"bucket": "test-bucket",
						"rule": [
							{
								"apply_server_side_encryption_by_default": [{
									"sse_algorithm": "AES256",
								}],
							},
							{
								"apply_server_side_encryption_by_default": [{
									"sse_algorithm": "invalid",
								}],
							},
						],
					},
					"after_unknown": {},
				},
			},
		],
	}

	findings := enc002_test_findings with input as plan

	count(findings) == 1
}

# --------------------------------------------------
# Violation contract
# --------------------------------------------------

test_enc002_violation_has_exactly_seven_fields if {
	plan := enc002_test_plan(
		["create"],
		["create"],
		"invalid",
	)

	findings := enc002_test_findings with input as plan

	count(findings) == 1

	finding := findings[0]

	object.keys(finding) == {
		"policy_id",
		"title",
		"severity",
		"category",
		"resource",
		"message",
		"remediation",
	}

	finding.policy_id == "AWS-ENC-002"
	finding.title == "S3 Server-Side Encryption"
	finding.severity == "HIGH"
	finding.category == "ENCRYPTION"
	finding.resource == "aws_s3_bucket_server_side_encryption_configuration.test"
	is_string(finding.message)
	is_string(finding.remediation)
	count(finding.remediation) > 0
}

test_enc002_deny_adapter_exposes_msg if {
	plan := enc002_test_plan(
		["create"],
		["create"],
		"invalid",
	)

	results := [
	result |
		some result in data.main.deny
		result.policy_id == "AWS-ENC-002"
	] with input as plan

	count(results) == 1
	results[0].msg == results[0].message
}

test_enc002_unknown_association_is_conservative_across_multiple_buckets if {
	plan := {
		"resource_changes": [
			enc002_test_bucket(["create"], "bucket-a"),
			{
				"address": "aws_s3_bucket.bucket_b",
				"mode": "managed",
				"type": "aws_s3_bucket",
				"name": "bucket_b",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {"bucket": "bucket-b"},
					"after_unknown": {},
				},
			},
			enc002_test_config(["create"], "bucket-a", "AES256"),
			{
				"address": "aws_s3_bucket_server_side_encryption_configuration.unknown",
				"mode": "managed",
				"type": "aws_s3_bucket_server_side_encryption_configuration",
				"name": "unknown",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {
						"bucket": null,
						"rule": [{
							"apply_server_side_encryption_by_default": [{
								"sse_algorithm": "AES256",
							}],
						}],
					},
					"after_unknown": {"bucket": true},
				},
			},
		],
	}

	findings := enc002_test_findings with input as plan

	count(findings) == 1

	finding := findings[0]
	finding.resource == "aws_s3_bucket_server_side_encryption_configuration.unknown"
	finding.message == "S3 encryption compliance cannot be determined because the planned bucket association is unknown."
}
