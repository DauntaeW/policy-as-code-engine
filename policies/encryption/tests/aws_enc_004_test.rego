package main

import rego.v1

# ==================================================
# AWS-ENC-004 — Customer-Managed KMS Unit Tests
# ==================================================

# --------------------------------------------------
# Test data and helpers
# --------------------------------------------------

enc004_test_approved_key := "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-1111-1111-111111111111"

enc004_test_unapproved_key := "arn:aws:kms:us-east-1:111122223333:key/33333333-3333-3333-3333-333333333333"

enc004_test_remediation := "Configure an explicitly approved customer-managed KMS key ARN and regenerate the Terraform plan."

enc004_test_make_change(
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

enc004_test_make_plan(changes) := {
	"resource_changes": changes,
}

enc004_test_findings(plan) := findings if {
	all := data.main.violations
		with input as plan
		with data.kms.approved_customer_managed_key_arns as [enc004_test_approved_key]

	findings := {
	violation |
		some violation in all
		violation.policy_id == "AWS-ENC-004"
	}
}

enc004_test_denials(plan) := denials if {
	all := data.main.deny
		with input as plan
		with data.kms.approved_customer_managed_key_arns as [enc004_test_approved_key]

	denials := {
	denial |
		some denial in all
		denial.policy_id == "AWS-ENC-004"
	}
}

enc004_test_s3_bucket(actions, tags) := {
	"address": "aws_s3_bucket.sensitive",
	"type": "aws_s3_bucket",
	"change": {
		"actions": actions,
		"after": {
			"bucket": "sensitive-bucket",
			"tags": tags,
		},
		"after_unknown": {},
	},
}

enc004_test_s3_config(actions, algorithm, key, after_unknown) := {
	"address": "aws_s3_bucket_server_side_encryption_configuration.sensitive",
	"type": "aws_s3_bucket_server_side_encryption_configuration",
	"change": {
		"actions": actions,
		"after": {
			"bucket": "sensitive-bucket",
			"rule": [{
				"apply_server_side_encryption_by_default": [{
					"sse_algorithm": algorithm,
					"kms_master_key_id": key,
				}],
			}],
		},
		"after_unknown": after_unknown,
	},
}

# --------------------------------------------------
# Standalone EBS volumes
# --------------------------------------------------

test_enc004_ebs_approved_key_is_compliant if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.approved",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": enc004_test_approved_key,
			},
			{},
		),
	])

	count(enc004_test_findings(plan)) == 0
}

test_enc004_ebs_unapproved_key_is_denied if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.unapproved",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": enc004_test_unapproved_key,
			},
			{},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.resource == "aws_ebs_volume.unapproved"
	finding.message == "Sensitive EBS volume does not use an approved customer-managed KMS key."
}

test_enc004_ebs_missing_key_is_denied if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.missing_key",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": null,
			},
			{},
		),
	])

	count(enc004_test_findings(plan)) == 1
}

test_enc004_ebs_unknown_key_is_indeterminate if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.unknown_key",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": null,
			},
			{"kms_key_id": true},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "Sensitive EBS volume KMS compliance cannot be determined because its planned key ARN is unknown."
}

test_enc004_ebs_unknown_classification_is_indeterminate if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.unknown_classification",
			["create"],
			{
				"tags": null,
				"kms_key_id": enc004_test_approved_key,
			},
			{"tags": true},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "EBS resource classification cannot be determined because DataClassification is unknown."
}

test_enc004_ebs_unclassified_resource_is_ignored if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.unclassified",
			["create"],
			{
				"tags": {"Environment": "test"},
				"kms_key_id": enc004_test_unapproved_key,
			},
			{},
		),
	])

	count(enc004_test_findings(plan)) == 0
}

# --------------------------------------------------
# EC2 instance EBS devices
# --------------------------------------------------

test_enc004_instance_volume_tags_approved_key_is_compliant if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_instance",
			"aws_instance.volume_tags",
			["create"],
			{
				"volume_tags": {"DataClassification": "Sensitive"},
				"root_block_device": [{
					"kms_key_id": enc004_test_approved_key,
				}],
				"ebs_block_device": [],
			},
			{},
		),
	])

	count(enc004_test_findings(plan)) == 0
}

test_enc004_instance_device_tags_unapproved_key_is_denied if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_instance",
			"aws_instance.device_tags",
			["create"],
			{
				"volume_tags": {},
				"root_block_device": [{
					"tags": {"DataClassification": "Sensitive"},
					"kms_key_id": enc004_test_unapproved_key,
				}],
				"ebs_block_device": [],
			},
			{},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "Sensitive EC2 root EBS device root_block_device[0] does not use an approved customer-managed KMS key."
}

test_enc004_instance_ebs_device_unknown_key_is_indeterminate if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_instance",
			"aws_instance.unknown_ebs_key",
			["create"],
			{
				"volume_tags": {"DataClassification": "Sensitive"},
				"root_block_device": [],
				"ebs_block_device": [{
					"kms_key_id": null,
				}],
			},
			{
				"ebs_block_device": [{
					"kms_key_id": true,
				}],
			},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "Sensitive EC2 EBS device ebs_block_device[0] has an unknown KMS key ARN."
}

# --------------------------------------------------
# Launch templates
# --------------------------------------------------

test_enc004_launch_template_approved_key_is_compliant if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_launch_template",
			"aws_launch_template.approved",
			["create"],
			{
				"tag_specifications": [{
					"resource_type": "volume",
					"tags": {"DataClassification": "Sensitive"},
				}],
				"block_device_mappings": [{
					"ebs": [{
						"kms_key_id": enc004_test_approved_key,
					}],
				}],
			},
			{},
		),
	])

	count(enc004_test_findings(plan)) == 0
}

test_enc004_launch_template_unapproved_key_is_denied if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_launch_template",
			"aws_launch_template.unapproved",
			["create"],
			{
				"tag_specifications": [{
					"resource_type": "volume",
					"tags": {"DataClassification": "Sensitive"},
				}],
				"block_device_mappings": [{
					"ebs": [{
						"kms_key_id": enc004_test_unapproved_key,
					}],
				}],
			},
			{},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "Sensitive launch template EBS mapping [0] does not use an approved customer-managed KMS key."
}

test_enc004_launch_template_unknown_key_is_indeterminate if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_launch_template",
			"aws_launch_template.unknown_key",
			["create"],
			{
				"tag_specifications": [{
					"resource_type": "volume",
					"tags": {"DataClassification": "Sensitive"},
				}],
				"block_device_mappings": [{
					"ebs": [{
						"kms_key_id": null,
					}],
				}],
			},
			{
				"block_device_mappings": [{
					"ebs": [{
						"kms_key_id": true,
					}],
				}],
			},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "Sensitive launch template EBS mapping [0] has an unknown KMS key ARN."
}

test_enc004_launch_template_missing_ebs_mapping_is_denied if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_launch_template",
			"aws_launch_template.missing_mapping",
			["create"],
			{
				"tag_specifications": [{
					"resource_type": "volume",
					"tags": {"DataClassification": "Sensitive"},
				}],
				"block_device_mappings": [],
			},
			{},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "Sensitive launch template does not expose an explicit EBS mapping with a customer-managed KMS key."
}

test_enc004_launch_template_unknown_classification_is_indeterminate if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_launch_template",
			"aws_launch_template.unknown_classification",
			["create"],
			{
				"tag_specifications": [],
				"block_device_mappings": [],
			},
			{"tag_specifications": true},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "Launch template volume classification cannot be determined because DataClassification is unknown."
}

# --------------------------------------------------
# S3 buckets and SSE configurations
# --------------------------------------------------

test_enc004_s3_approved_key_is_compliant if {
	plan := enc004_test_make_plan([
		enc004_test_s3_bucket(
			["create"],
			{"DataClassification": "Sensitive"},
		),
		enc004_test_s3_config(
			["create"],
			"aws:kms",
			enc004_test_approved_key,
			{},
		),
	])

	count(enc004_test_findings(plan)) == 0
}

test_enc004_s3_unapproved_key_is_denied if {
	plan := enc004_test_make_plan([
		enc004_test_s3_bucket(
			["create"],
			{"DataClassification": "Sensitive"},
		),
		enc004_test_s3_config(
			["create"],
			"aws:kms",
			enc004_test_unapproved_key,
			{},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.resource == "aws_s3_bucket_server_side_encryption_configuration.sensitive"
	finding.message == "Sensitive S3 bucket does not use an approved customer-managed KMS key."
}

test_enc004_s3_aes256_is_denied_for_sensitive_bucket if {
	plan := enc004_test_make_plan([
		enc004_test_s3_bucket(
			["create"],
			{"DataClassification": "Sensitive"},
		),
		enc004_test_s3_config(
			["create"],
			"AES256",
			null,
			{},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "Sensitive S3 bucket does not use an approved KMS-based server-side encryption algorithm."
}

test_enc004_s3_missing_configuration_is_denied if {
	plan := enc004_test_make_plan([
		enc004_test_s3_bucket(
			["create"],
			{"DataClassification": "Sensitive"},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "Sensitive S3 bucket does not have an active explicit server-side encryption configuration."
}

test_enc004_s3_unknown_key_is_indeterminate if {
	plan := enc004_test_make_plan([
		enc004_test_s3_bucket(
			["create"],
			{"DataClassification": "Sensitive"},
		),
		enc004_test_s3_config(
			["create"],
			"aws:kms",
			null,
			{
				"rule": [{
					"apply_server_side_encryption_by_default": [{
						"kms_master_key_id": true,
					}],
				}],
			},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "Sensitive S3 bucket KMS compliance cannot be determined because kms_master_key_id is unknown."
}

test_enc004_s3_unknown_algorithm_is_indeterminate if {
	plan := enc004_test_make_plan([
		enc004_test_s3_bucket(
			["create"],
			{"DataClassification": "Sensitive"},
		),
		enc004_test_s3_config(
			["create"],
			null,
			null,
			{
				"rule": [{
					"apply_server_side_encryption_by_default": [{
						"sse_algorithm": true,
					}],
				}],
			},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "S3 customer-managed KMS compliance cannot be determined because the SSE algorithm is unknown."
}

test_enc004_s3_unknown_bucket_association_is_indeterminate if {
	plan := enc004_test_make_plan([
		enc004_test_s3_bucket(
			["create"],
			{"DataClassification": "Sensitive"},
		),
		enc004_test_make_change(
			"aws_s3_bucket_server_side_encryption_configuration",
			"aws_s3_bucket_server_side_encryption_configuration.unknown_association",
			["create"],
			{
				"bucket": null,
				"rule": [{
					"apply_server_side_encryption_by_default": [{
						"sse_algorithm": "aws:kms",
						"kms_master_key_id": enc004_test_approved_key,
					}],
				}],
			},
			{"bucket": true},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "S3 customer-managed KMS compliance cannot be determined because the SSE configuration bucket association is unknown."
}

# --------------------------------------------------
# RDS DB instances and clusters
# --------------------------------------------------

test_enc004_rds_db_instance_approved_key_is_compliant if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_db_instance",
			"aws_db_instance.approved",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"storage_encrypted": true,
				"kms_key_id": enc004_test_approved_key,
			},
			{},
		),
	])

	count(enc004_test_findings(plan)) == 0
}

test_enc004_rds_cluster_unapproved_key_is_denied if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_rds_cluster",
			"aws_rds_cluster.unapproved",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"storage_encrypted": true,
				"kms_key_id": enc004_test_unapproved_key,
			},
			{},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "Sensitive RDS resource does not use an approved customer-managed KMS key."
}

test_enc004_rds_unknown_key_is_indeterminate if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_db_instance",
			"aws_db_instance.unknown_key",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"storage_encrypted": true,
				"kms_key_id": null,
			},
			{"kms_key_id": true},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "Sensitive RDS resource KMS compliance cannot be determined because kms_key_id is unknown."
}

test_enc004_rds_encryption_disabled_is_owned_by_enc003 if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_db_instance",
			"aws_db_instance.storage_not_encrypted",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"storage_encrypted": false,
				"kms_key_id": null,
			},
			{},
		),
	])

	# ENC-003 owns the storage_encrypted=false finding.
	# ENC-004 must not emit a duplicate KMS finding.
	count(enc004_test_findings(plan)) == 0
}

test_enc004_rds_cluster_instance_is_out_of_scope if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_rds_cluster_instance",
			"aws_rds_cluster_instance.inherited",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": enc004_test_unapproved_key,
			},
			{},
		),
	])

	count(enc004_test_findings(plan)) == 0
}

# --------------------------------------------------
# Lifecycle behavior
# --------------------------------------------------

test_enc004_create_update_and_replacements_are_evaluated if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.create",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": null,
			},
			{},
		),
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.update",
			["update"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": null,
			},
			{},
		),
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.replace_delete_create",
			["delete", "create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": null,
			},
			{},
		),
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.replace_create_delete",
			["create", "delete"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": null,
			},
			{},
		),
	])

	count(enc004_test_findings(plan)) == 4
}

test_enc004_delete_only_and_noop_are_ignored if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.delete",
			["delete"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": null,
			},
			{},
		),
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.noop",
			["no-op"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": null,
			},
			{},
		),
	])

	count(enc004_test_findings(plan)) == 0
}

# --------------------------------------------------
# Unknown handling and precedence
# --------------------------------------------------

test_enc004_unrelated_unknown_attribute_is_ignored if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.unrelated_unknown",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": enc004_test_approved_key,
			},
			{"description": true},
		),
	])

	count(enc004_test_findings(plan)) == 0
}

test_enc004_known_unapproved_key_takes_precedence_over_unknown_marker if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.known_unapproved_and_unknown",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": enc004_test_unapproved_key,
			},
			{"kms_key_id": true},
		),
	])

	findings := enc004_test_findings(plan)

	count(findings) == 1

	some finding in findings
	finding.message == "Sensitive EBS volume does not use an approved customer-managed KMS key."
}

# --------------------------------------------------
# Violation contract and Conftest adapter
# --------------------------------------------------

test_enc004_violation_has_exactly_seven_canonical_fields if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.contract",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": enc004_test_unapproved_key,
			},
			{},
		),
	])

	findings := enc004_test_findings(plan)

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

	finding.policy_id == "AWS-ENC-004"
	finding.title == "Customer-Managed KMS Enforcement"
	finding.severity == "HIGH"
	finding.category == "ENCRYPTION"
	finding.resource == "aws_ebs_volume.contract"
	is_string(finding.message)
	finding.remediation == enc004_test_remediation
}

test_enc004_conftest_adapter_exposes_msg if {
	plan := enc004_test_make_plan([
		enc004_test_make_change(
			"aws_ebs_volume",
			"aws_ebs_volume.adapter",
			["create"],
			{
				"tags": {"DataClassification": "Sensitive"},
				"kms_key_id": enc004_test_unapproved_key,
			},
			{},
		),
	])

	denials := enc004_test_denials(plan)

	count(denials) == 1

	some denial in denials
	denial.policy_id == "AWS-ENC-004"
	denial.msg == denial.message
}
