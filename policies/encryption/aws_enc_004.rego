package main

import rego.v1

# ==================================================
# AWS-ENC-004 — Customer-Managed KMS Enforcement
#
# Sensitive resources must use an explicitly approved
# customer-managed KMS key ARN.
#
# Approval source:
#   data.kms.approved_customer_managed_key_arns
#
# Scope:
#   aws_ebs_volume
#   aws_instance EBS devices
#   aws_launch_template EBS mappings
#   aws_s3_bucket + associated SSE configuration
#   aws_db_instance
#   aws_rds_cluster
#
# An unapproved ARN is not proof that a key is AWS-managed.
# The allowlist represents the organization's approval decision.
# ==================================================

# --------------------------------------------------
# Approved key data
# --------------------------------------------------

enc004_approved_key_arns := arns if {
	arns := data.kms.approved_customer_managed_key_arns
} else := []

enc004_key_is_approved(key) if {
	is_string(key)
	key in enc004_approved_key_arns
}

# --------------------------------------------------
# Lifecycle handling
# --------------------------------------------------

enc004_is_active(rc) if {
	actions := object.get(object.get(rc, "change", {}), "actions", [])
	"create" in actions
}

enc004_is_active(rc) if {
	actions := object.get(object.get(rc, "change", {}), "actions", [])
	"update" in actions
}

enc004_is_delete_only(rc) if {
	actions := object.get(object.get(rc, "change", {}), "actions", [])
	actions == ["delete"]
}

enc004_is_noop(rc) if {
	actions := object.get(object.get(rc, "change", {}), "actions", [])
	actions == ["no-op"]
}

enc004_is_active_or_noop(rc) if {
	enc004_is_active(rc)
}

enc004_is_active_or_noop(rc) if {
	enc004_is_noop(rc)
}

# --------------------------------------------------
# Classification helpers
# --------------------------------------------------

enc004_tag_is_sensitive(tags) if {
	is_object(tags)
	object.get(tags, "DataClassification", null) == "Sensitive"
}

# A tag value is unknown when the whole tag map or the
# specific DataClassification value is marked unknown.
enc004_tag_value_is_unknown(value) if {
	value == true
}

enc004_tag_value_is_unknown(value) if {
	is_object(value)
	object.get(value, "DataClassification", false) == true
}

enc004_classification_is_unknown(after_unknown, attribute) if {
	value := object.get(after_unknown, attribute, false)
	enc004_tag_value_is_unknown(value)
}

# --------------------------------------------------
# Unknown-value helpers
# --------------------------------------------------

enc004_attribute_is_unknown(rc, attribute) if {
	change := object.get(rc, "change", {})
	unknown := object.get(change, "after_unknown", {})
	object.get(unknown, attribute, false) == true
}

enc004_nested_attribute_is_unknown(
	rc,
	collection_attribute,
	collection_index,
	nested_attribute,
	nested_index,
	field,
) if {
	change := object.get(rc, "change", {})
	unknown := object.get(change, "after_unknown", {})

	collection_unknown := object.get(
		unknown,
		collection_attribute,
		[],
	)
	is_array(collection_unknown)
	count(collection_unknown) > collection_index

	collection_item := collection_unknown[collection_index]
	nested_unknown := object.get(
		collection_item,
		nested_attribute,
		[],
	)
	is_array(nested_unknown)
	count(nested_unknown) > nested_index

	nested_item := nested_unknown[nested_index]
	object.get(nested_item, field, false) == true
}

# --------------------------------------------------
# Canonical violation builders
# --------------------------------------------------

enc004_confirmed_violation(address, message, remediation) := {
	"policy_id": "AWS-ENC-004",
	"title": "Customer-Managed KMS Enforcement",
	"severity": "HIGH",
	"category": "ENCRYPTION",
	"resource": address,
	"message": message,
	"remediation": remediation,
}

enc004_indeterminate_violation(address, message, remediation) := {
	"policy_id": "AWS-ENC-004",
	"title": "Customer-Managed KMS Enforcement",
	"severity": "HIGH",
	"category": "ENCRYPTION",
	"resource": address,
	"message": message,
	"remediation": remediation,
}

enc004_key_remediation := "Configure an explicitly approved customer-managed KMS key ARN and regenerate the Terraform plan."

# ==================================================
# Standalone EBS volumes
# ==================================================

# Confirmed: Sensitive volume has no approved key.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_ebs_volume"
	enc004_is_active(rc)

	change := object.get(rc, "change", {})
	after := object.get(change, "after", {})
	unknown := object.get(change, "after_unknown", {})

	enc004_tag_is_sensitive(object.get(after, "tags", null))

	key := object.get(after, "kms_key_id", null)
	not enc004_attribute_is_unknown(rc, "kms_key_id")
	not enc004_key_is_approved(key)

	violation := enc004_confirmed_violation(
		rc.address,
		"Sensitive EBS volume does not use an approved customer-managed KMS key.",
		enc004_key_remediation,
	)
}

# Indeterminate: classification or KMS key is unknown.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_ebs_volume"
	enc004_is_active(rc)

	change := object.get(rc, "change", {})
	after := object.get(change, "after", {})
	unknown := object.get(change, "after_unknown", {})

	enc004_tag_is_sensitive(object.get(after, "tags", null))

	enc004_attribute_is_unknown(rc, "kms_key_id")

	violation := enc004_indeterminate_violation(
		rc.address,
		"Sensitive EBS volume KMS compliance cannot be determined because its planned key ARN is unknown.",
		enc004_key_remediation,
	)
}

violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_ebs_volume"
	enc004_is_active(rc)

	change := object.get(rc, "change", {})
	after := object.get(change, "after", {})
	unknown := object.get(change, "after_unknown", {})

	enc004_classification_is_unknown(unknown, "tags")
	not enc004_tag_is_sensitive(object.get(after, "tags", null))

	violation := enc004_indeterminate_violation(
		rc.address,
		"EBS resource classification cannot be determined because DataClassification is unknown.",
		"Resolve the DataClassification tag and regenerate the Terraform plan.",
	)
}

# ==================================================
# EC2 instance EBS devices
# ==================================================

# Sensitive designation can come from volume_tags or
# from the individual root/EBS block-device tags.
# A Sensitive designation from either source wins.

enc004_instance_device_is_sensitive(rc, collection, index, device) if {
	after := object.get(rc.change, "after", {})
	volume_tags := object.get(after, "volume_tags", {})
	enc004_tag_is_sensitive(volume_tags)
}

enc004_instance_device_is_sensitive(rc, collection, index, device) if {
	tags := object.get(device, "tags", null)
	enc004_tag_is_sensitive(tags)
}

enc004_instance_device_classification_unknown(
	rc,
	collection,
	index,
	device,
) if {
	after := object.get(rc.change, "after", {})
	unknown := object.get(rc.change, "after_unknown", {})

	volume_tags_unknown := object.get(unknown, "volume_tags", false)
	enc004_tag_value_is_unknown(volume_tags_unknown)
	not enc004_tag_is_sensitive(object.get(after, "volume_tags", null))
}

enc004_instance_device_classification_unknown(
	rc,
	collection,
	index,
	device,
) if {
	unknown := object.get(rc.change, "after_unknown", {})
	unknown_devices := object.get(unknown, collection, [])

	is_array(unknown_devices)
	count(unknown_devices) > index

	device_unknown := unknown_devices[index]
	tags_unknown := object.get(device_unknown, "tags", false)
	enc004_tag_value_is_unknown(tags_unknown)

	not enc004_tag_is_sensitive(object.get(device, "tags", null))
	not enc004_instance_device_is_sensitive(rc, collection, index, device)
}

enc004_instance_device_key_unknown(rc, collection, index) if {
	enc004_nested_attribute_is_unknown(
		rc,
		collection,
		index,
		"",
		0,
		"kms_key_id",
	)
}

# Handle the nested device structure directly.
enc004_instance_device_key_unknown(rc, collection, index) if {
	unknown := object.get(rc.change, "after_unknown", {})
	unknown_devices := object.get(unknown, collection, [])

	is_array(unknown_devices)
	count(unknown_devices) > index

	device_unknown := unknown_devices[index]
	object.get(device_unknown, "kms_key_id", false) == true
}

# Confirmed violation for an individual sensitive device.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	enc004_is_active(rc)

	after := object.get(rc.change, "after", {})
	devices := object.get(after, "root_block_device", [])

	some index
	index < count(devices)
	device := devices[index]

	enc004_instance_device_is_sensitive(
		rc,
		"root_block_device",
		index,
		device,
	)

	key := object.get(device, "kms_key_id", null)
	not enc004_instance_device_key_unknown(
		rc,
		"root_block_device",
		index,
	)
	not enc004_key_is_approved(key)

	violation := enc004_confirmed_violation(
		rc.address,
		sprintf(
			"Sensitive EC2 root EBS device root_block_device[%d] does not use an approved customer-managed KMS key.",
			[index],
		),
		enc004_key_remediation,
	)
}

violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	enc004_is_active(rc)

	after := object.get(rc.change, "after", {})
	devices := object.get(after, "ebs_block_device", [])

	some index
	index < count(devices)
	device := devices[index]

	enc004_instance_device_is_sensitive(
		rc,
		"ebs_block_device",
		index,
		device,
	)

	key := object.get(device, "kms_key_id", null)
	not enc004_instance_device_key_unknown(
		rc,
		"ebs_block_device",
		index,
	)
	not enc004_key_is_approved(key)

	violation := enc004_confirmed_violation(
		rc.address,
		sprintf(
			"Sensitive EC2 EBS device ebs_block_device[%d] does not use an approved customer-managed KMS key.",
			[index],
		),
		enc004_key_remediation,
	)
}

# Indeterminate key for a known Sensitive root device.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	enc004_is_active(rc)

	after := object.get(rc.change, "after", {})
	devices := object.get(after, "root_block_device", [])

	some index
	index < count(devices)
	device := devices[index]

	enc004_instance_device_is_sensitive(
		rc,
		"root_block_device",
		index,
		device,
	)
	enc004_instance_device_key_unknown(
		rc,
		"root_block_device",
		index,
	)

	violation := enc004_indeterminate_violation(
		rc.address,
		sprintf(
			"Sensitive EC2 root EBS device root_block_device[%d] has an unknown KMS key ARN.",
			[index],
		),
		enc004_key_remediation,
	)
}

violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	enc004_is_active(rc)

	after := object.get(rc.change, "after", {})
	devices := object.get(after, "ebs_block_device", [])

	some index
	index < count(devices)
	device := devices[index]

	enc004_instance_device_is_sensitive(
		rc,
		"ebs_block_device",
		index,
		device,
	)
	enc004_instance_device_key_unknown(
		rc,
		"ebs_block_device",
		index,
	)

	violation := enc004_indeterminate_violation(
		rc.address,
		sprintf(
			"Sensitive EC2 EBS device ebs_block_device[%d] has an unknown KMS key ARN.",
			[index],
		),
		enc004_key_remediation,
	)
}

# Unknown classification for a known device.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	enc004_is_active(rc)

	after := object.get(rc.change, "after", {})
	collection := "root_block_device"
	devices := object.get(after, collection, [])

	some index
	index < count(devices)
	device := devices[index]

	enc004_instance_device_classification_unknown(
		rc,
		collection,
		index,
		device,
	)

	violation := enc004_indeterminate_violation(
		rc.address,
		sprintf(
			"EC2 root EBS device root_block_device[%d] classification cannot be determined because DataClassification is unknown.",
			[index],
		),
		"Resolve the DataClassification tag and regenerate the Terraform plan.",
	)
}

violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	enc004_is_active(rc)

	after := object.get(rc.change, "after", {})
	collection := "ebs_block_device"
	devices := object.get(after, collection, [])

	some index
	index < count(devices)
	device := devices[index]

	enc004_instance_device_classification_unknown(
		rc,
		collection,
		index,
		device,
	)

	violation := enc004_indeterminate_violation(
		rc.address,
		sprintf(
			"EC2 EBS device ebs_block_device[%d] classification cannot be determined because DataClassification is unknown.",
			[index],
		),
		"Resolve the DataClassification tag and regenerate the Terraform plan.",
	)
}

# If volume_tags designates every attached volume Sensitive,
# an unknown device collection makes its KMS configuration indeterminate.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	enc004_is_active(rc)

	after := object.get(rc.change, "after", {})
	unknown := object.get(rc.change, "after_unknown", {})
	enc004_tag_is_sensitive(object.get(after, "volume_tags", null))

	object.get(unknown, "root_block_device", false) == true

	violation := enc004_indeterminate_violation(
		rc.address,
		"Sensitive EC2 root EBS device configuration is unknown.",
		"Resolve the root EBS device configuration and its KMS key ARN.",
	)
}

violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	enc004_is_active(rc)

	after := object.get(rc.change, "after", {})
	unknown := object.get(rc.change, "after_unknown", {})
	enc004_tag_is_sensitive(object.get(after, "volume_tags", null))

	object.get(unknown, "ebs_block_device", false) == true

	violation := enc004_indeterminate_violation(
		rc.address,
		"Sensitive EC2 additional EBS device configuration is unknown.",
		"Resolve the additional EBS device configuration and its KMS key ARN.",
	)
}

# ==================================================
# Launch templates
# ==================================================

enc004_lt_has_sensitive_volume_tag(rc) if {
	after := object.get(rc.change, "after", {})
	specifications := object.get(after, "tag_specifications", [])

	some index
	index < count(specifications)
	specification := specifications[index]
	specification.resource_type == "volume"
	enc004_tag_is_sensitive(specification.tags)
}

enc004_lt_classification_unknown(rc) if {
	unknown := object.get(rc.change, "after_unknown", {})
	object.get(unknown, "tag_specifications", false) == true
}

enc004_lt_classification_unknown(rc) if {
	after := object.get(rc.change, "after", {})
	unknown := object.get(rc.change, "after_unknown", {})
	specifications := object.get(after, "tag_specifications", [])
	unknown_specifications := object.get(
		unknown,
		"tag_specifications",
		[],
	)

	some index
	index < count(specifications)
	index < count(unknown_specifications)

	specification := specifications[index]
	specification.resource_type == "volume"

	unknown_specification := unknown_specifications[index]
	enc004_tag_value_is_unknown(object.get(unknown_specification, "tags", false))

	not enc004_tag_is_sensitive(specification.tags)
}

enc004_lt_ebs_key_unknown(rc, mapping_index, device_index) if {
	unknown := object.get(rc.change, "after_unknown", {})
	mappings := object.get(unknown, "block_device_mappings", [])

	is_array(mappings)
	count(mappings) > mapping_index

	mapping_unknown := mappings[mapping_index]
	ebs_unknown := object.get(mapping_unknown, "ebs", [])

	is_array(ebs_unknown)
	count(ebs_unknown) > device_index

	device_unknown := ebs_unknown[device_index]
	object.get(device_unknown, "kms_key_id", false) == true
}

enc004_lt_has_ebs_device(rc) if {
	after := object.get(rc.change, "after", {})
	mappings := object.get(after, "block_device_mappings", [])

	some mapping in mappings
	devices := object.get(mapping, "ebs", [])
	count(devices) > 0
}

# Confirmed violation for each Sensitive EBS mapping.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_launch_template"
	enc004_is_active(rc)
	enc004_lt_has_sensitive_volume_tag(rc)

	after := object.get(rc.change, "after", {})
	mappings := object.get(after, "block_device_mappings", [])

	some mapping_index
	mapping_index < count(mappings)
	mapping := mappings[mapping_index]
	devices := object.get(mapping, "ebs", [])

	some device_index
	device_index < count(devices)
	device := devices[device_index]

	key := object.get(device, "kms_key_id", null)
	not enc004_lt_ebs_key_unknown(
		rc,
		mapping_index,
		device_index,
	)
	not enc004_key_is_approved(key)

	violation := enc004_confirmed_violation(
		rc.address,
		sprintf(
			"Sensitive launch template EBS mapping [%d] does not use an approved customer-managed KMS key.",
			[mapping_index],
		),
		enc004_key_remediation,
	)
}

violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_launch_template"
	enc004_is_active(rc)
	enc004_lt_has_sensitive_volume_tag(rc)

	after := object.get(rc.change, "after", {})
	mappings := object.get(after, "block_device_mappings", [])

	some mapping_index
	mapping_index < count(mappings)
	mapping := mappings[mapping_index]
	devices := object.get(mapping, "ebs", [])

	some device_index, _ in devices

	enc004_lt_ebs_key_unknown(
		rc,
		mapping_index,
		device_index,
	)

	violation := enc004_indeterminate_violation(
		rc.address,
		sprintf(
			"Sensitive launch template EBS mapping [%d] has an unknown KMS key ARN.",
			[mapping_index],
		),
		enc004_key_remediation,
	)
}

# No explicit EBS mapping or KMS configuration.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_launch_template"
	enc004_is_active(rc)
	enc004_lt_has_sensitive_volume_tag(rc)

	not enc004_lt_has_ebs_device(rc)

	unknown := object.get(rc.change, "after_unknown", {})
	object.get(unknown, "block_device_mappings", false) != true

	violation := enc004_confirmed_violation(
		rc.address,
		"Sensitive launch template does not expose an explicit EBS mapping with a customer-managed KMS key.",
		enc004_key_remediation,
	)
}

# Unknown EBS mapping collection.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_launch_template"
	enc004_is_active(rc)
	enc004_lt_has_sensitive_volume_tag(rc)

	unknown := object.get(rc.change, "after_unknown", {})
	object.get(unknown, "block_device_mappings", false) == true

	violation := enc004_indeterminate_violation(
		rc.address,
		"Sensitive launch template EBS mapping configuration is unknown.",
		"Resolve the EBS block-device mappings and their KMS key ARNs.",
	)
}

# Unknown Sensitive classification.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_launch_template"
	enc004_is_active(rc)

	enc004_lt_classification_unknown(rc)
	not enc004_lt_has_sensitive_volume_tag(rc)

	violation := enc004_indeterminate_violation(
		rc.address,
		"Launch template volume classification cannot be determined because DataClassification is unknown.",
		"Resolve the volume tag specification and regenerate the Terraform plan.",
	)
}

# ==================================================
# S3 bucket encryption
# ==================================================

enc004_config_bucket_name(config) := name if {
	enc004_is_delete_only(config)
	before := object.get(config.change, "before", {})
	name := object.get(before, "bucket", null)
	is_string(name)
}

enc004_config_bucket_name(config) := name if {
	not enc004_is_delete_only(config)
	after := object.get(config.change, "after", {})
	name := object.get(after, "bucket", null)
	is_string(name)
}

enc004_config_bucket_association_unknown(config) if {
	not enc004_is_delete_only(config)
	after := object.get(config.change, "after", {})
	not is_string(object.get(after, "bucket", null))
}

enc004_config_bucket_association_unknown(config) if {
	not enc004_is_delete_only(config)
	unknown := object.get(config.change, "after_unknown", {})
	object.get(unknown, "bucket", false) == true
}

enc004_has_sensitive_bucket(bucket_name) if {
	some bucket in input.resource_changes
	bucket.type == "aws_s3_bucket"
	enc004_is_active_or_noop(bucket)

	after := object.get(bucket.change, "after", {})
	after.bucket == bucket_name
	enc004_tag_is_sensitive(object.get(after, "tags", null))
}

enc004_has_matching_sse_config(bucket_name) if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc004_is_delete_only(config)

	after := object.get(config.change, "after", {})
	after.bucket == bucket_name
}

enc004_has_unresolved_sse_association if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc004_is_delete_only(config)
	enc004_config_bucket_association_unknown(config)
}

# A no-op bucket is context only when its SSE configuration
# is actively created, updated, or deleted.
enc004_bucket_requires_evaluation(bucket) if {
	enc004_is_active(bucket)
}

enc004_bucket_requires_evaluation(bucket) if {
	enc004_is_noop(bucket)
	after := object.get(bucket.change, "after", {})
	bucket_name := object.get(after, "bucket", null)
	is_string(bucket_name)

	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	enc004_is_active(config)

	config_after := object.get(config.change, "after", {})
	config_after.bucket == bucket_name
}

enc004_bucket_requires_evaluation(bucket) if {
	enc004_is_noop(bucket)
	after := object.get(bucket.change, "after", {})
	bucket_name := object.get(after, "bucket", null)
	is_string(bucket_name)

	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	enc004_is_delete_only(config)

	before := object.get(config.change, "before", {})
	before.bucket == bucket_name
}

enc004_sse_config_is_evaluated(config) if {
	enc004_is_active(config)
	after := object.get(config.change, "after", {})
	bucket_name := object.get(after, "bucket", null)
	is_string(bucket_name)
	enc004_has_sensitive_bucket(bucket_name)
}

enc004_sse_config_is_evaluated(config) if {
	enc004_is_noop(config)
	after := object.get(config.change, "after", {})
	bucket_name := object.get(after, "bucket", null)
	is_string(bucket_name)

	some bucket in input.resource_changes
	bucket.type == "aws_s3_bucket"
	enc004_is_active(bucket)
	bucket_after := object.get(bucket.change, "after", {})
	bucket_after.bucket == bucket_name
	enc004_tag_is_sensitive(object.get(bucket_after, "tags", null))
}

# Missing SSE configuration, including deletion of the
# configuration while the Sensitive bucket remains.
violations contains violation if {
	some bucket in input.resource_changes
	bucket.type == "aws_s3_bucket"
	enc004_bucket_requires_evaluation(bucket)

	after := object.get(bucket.change, "after", {})
	enc004_tag_is_sensitive(object.get(after, "tags", null))

	bucket_name := object.get(after, "bucket", null)
	is_string(bucket_name)

	not enc004_has_matching_sse_config(bucket_name)
	not enc004_has_unresolved_sse_association

	violation := enc004_confirmed_violation(
		bucket.address,
		"Sensitive S3 bucket does not have an active explicit server-side encryption configuration.",
		"Add an aws_s3_bucket_server_side_encryption_configuration resource and configure an approved customer-managed KMS key.",
	)
}

# Unknown bucket classification.
violations contains violation if {
	some bucket in input.resource_changes
	bucket.type == "aws_s3_bucket"
	enc004_bucket_requires_evaluation(bucket)

	after := object.get(bucket.change, "after", {})
	unknown := object.get(bucket.change, "after_unknown", {})

	enc004_classification_is_unknown(unknown, "tags")
	not enc004_tag_is_sensitive(object.get(after, "tags", null))

	violation := enc004_indeterminate_violation(
		bucket.address,
		"S3 bucket classification cannot be determined because DataClassification is unknown.",
		"Resolve the DataClassification tag and regenerate the Terraform plan.",
	)
}

# Unknown SSE bucket association.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	enc004_is_active(config)
	enc004_config_bucket_association_unknown(config)

	some bucket in input.resource_changes
	bucket.type == "aws_s3_bucket"
	enc004_is_active_or_noop(bucket)
	after := object.get(bucket.change, "after", {})
	enc004_tag_is_sensitive(object.get(after, "tags", null))

	violation := enc004_indeterminate_violation(
		config.address,
		"S3 customer-managed KMS compliance cannot be determined because the SSE configuration bucket association is unknown.",
		"Resolve the SSE configuration bucket association and regenerate the Terraform plan.",
	)
}

# Unknown rule collection.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	enc004_sse_config_is_evaluated(config)

	unknown := object.get(config.change, "after_unknown", {})
	object.get(unknown, "rule", false) == true

	violation := enc004_indeterminate_violation(
		config.address,
		"S3 customer-managed KMS compliance cannot be determined because the encryption rule collection is unknown.",
		"Resolve the S3 encryption rule configuration and regenerate the Terraform plan.",
	)
}

# Missing encryption rule.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	enc004_sse_config_is_evaluated(config)

	after := object.get(config.change, "after", {})
	rules := object.get(after, "rule", [])
	is_array(rules)
	count(rules) == 0

	unknown := object.get(config.change, "after_unknown", {})
	object.get(unknown, "rule", false) != true

	violation := enc004_confirmed_violation(
		config.address,
		"S3 encryption configuration contains no encryption rule.",
		"Add a default encryption rule using aws:kms or aws:kms:dsse and an approved customer-managed KMS key ARN.",
	)
}

enc004_s3_default_block_unknown(config, rule_index) if {
	unknown := object.get(config.change, "after_unknown", {})
	unknown_rules := object.get(unknown, "rule", [])
	is_array(unknown_rules)
	count(unknown_rules) > rule_index
	object.get(
		unknown_rules[rule_index],
		"apply_server_side_encryption_by_default",
		false,
	) == true
}

# Missing or unknown default-encryption block.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	enc004_sse_config_is_evaluated(config)

	after := object.get(config.change, "after", {})
	rules := object.get(after, "rule", [])

	some rule_index
	rule_index < count(rules)
	rule := rules[rule_index]
	defaults := object.get(
		rule,
		"apply_server_side_encryption_by_default",
		[],
	)
	is_array(defaults)
	count(defaults) == 0

	not enc004_s3_default_block_unknown(config, rule_index)

	violation := enc004_confirmed_violation(
		config.address,
		"S3 encryption rule is missing its default encryption block.",
		"Configure apply_server_side_encryption_by_default with aws:kms or aws:kms:dsse and an approved customer-managed KMS key ARN.",
	)
}

enc004_s3_algorithm_unknown(config, rule_index, default_index) if {
	unknown := object.get(config.change, "after_unknown", {})
	unknown_rules := object.get(unknown, "rule", [])
	is_array(unknown_rules)
	count(unknown_rules) > rule_index
	unknown_rule := unknown_rules[rule_index]
	unknown_defaults := object.get(
		unknown_rule,
		"apply_server_side_encryption_by_default",
		[],
	)
	is_array(unknown_defaults)
	count(unknown_defaults) > default_index
	object.get(
		unknown_defaults[default_index],
		"sse_algorithm",
		false,
	) == true
}

# Evaluate each default-encryption block.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	enc004_sse_config_is_evaluated(config)

	after := object.get(config.change, "after", {})
	rules := object.get(after, "rule", [])

	some rule_index
	rule_index < count(rules)
	rule := rules[rule_index]
	defaults := object.get(
		rule,
		"apply_server_side_encryption_by_default",
		[],
	)

	some default_index
	default_index < count(defaults)
	default_block := defaults[default_index]

	algorithm := object.get(default_block, "sse_algorithm", null)
	algorithm != "aws:kms"
	algorithm != "aws:kms:dsse"

	not enc004_s3_algorithm_unknown(config, rule_index, default_index)

	violation := enc004_confirmed_violation(
		config.address,
		"Sensitive S3 bucket does not use an approved KMS-based server-side encryption algorithm.",
		"Set sse_algorithm to aws:kms or aws:kms:dsse and configure an approved customer-managed KMS key ARN.",
	)
}

# Unknown SSE algorithm.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	enc004_sse_config_is_evaluated(config)

	after := object.get(config.change, "after", {})
	rules := object.get(after, "rule", [])

	some rule_index
	rule_index < count(rules)
	rule := rules[rule_index]
	defaults := object.get(
		rule,
		"apply_server_side_encryption_by_default",
		[],
	)

	some default_index
	default_index < count(defaults)

	unknown := object.get(config.change, "after_unknown", {})
	unknown_rules := object.get(unknown, "rule", [])
	is_array(unknown_rules)
	count(unknown_rules) > rule_index

	unknown_rule := unknown_rules[rule_index]
	unknown_defaults := object.get(
		unknown_rule,
		"apply_server_side_encryption_by_default",
		[],
	)
	is_array(unknown_defaults)
	count(unknown_defaults) > default_index

	object.get(
		unknown_defaults[default_index],
		"sse_algorithm",
		false,
	) == true

	violation := enc004_indeterminate_violation(
		config.address,
		"S3 customer-managed KMS compliance cannot be determined because the SSE algorithm is unknown.",
		"Resolve sse_algorithm to aws:kms or aws:kms:dsse and regenerate the Terraform plan.",
	)
}

# Missing, unapproved, or unknown KMS key.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	enc004_sse_config_is_evaluated(config)

	after := object.get(config.change, "after", {})
	rules := object.get(after, "rule", [])

	some rule_index
	rule_index < count(rules)
	rule := rules[rule_index]
	defaults := object.get(
		rule,
		"apply_server_side_encryption_by_default",
		[],
	)

	some default_index
	default_index < count(defaults)
	default_block := defaults[default_index]

	algorithm := object.get(default_block, "sse_algorithm", null)
	algorithm in {"aws:kms", "aws:kms:dsse"}

	key := object.get(default_block, "kms_master_key_id", null)

	unknown := object.get(config.change, "after_unknown", {})
	unknown_rules := object.get(unknown, "rule", [])
	is_array(unknown_rules)
	count(unknown_rules) > rule_index

	unknown_rule := unknown_rules[rule_index]
	unknown_defaults := object.get(
		unknown_rule,
		"apply_server_side_encryption_by_default",
		[],
	)
	is_array(unknown_defaults)
	count(unknown_defaults) > default_index

	not object.get(
		unknown_defaults[default_index],
		"kms_master_key_id",
		false,
	) == true

	not enc004_key_is_approved(key)

	violation := enc004_confirmed_violation(
		config.address,
		"Sensitive S3 bucket does not use an approved customer-managed KMS key.",
		enc004_key_remediation,
	)
}

violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	enc004_sse_config_is_evaluated(config)

	after := object.get(config.change, "after", {})
	rules := object.get(after, "rule", [])

	some rule_index
	rule_index < count(rules)
	rule := rules[rule_index]
	defaults := object.get(
		rule,
		"apply_server_side_encryption_by_default",
		[],
	)

	some default_index
	default_index < count(defaults)
	default_block := defaults[default_index]

	algorithm := object.get(default_block, "sse_algorithm", null)
	algorithm in {"aws:kms", "aws:kms:dsse"}

	unknown := object.get(config.change, "after_unknown", {})
	unknown_rules := object.get(unknown, "rule", [])
	is_array(unknown_rules)
	count(unknown_rules) > rule_index

	unknown_rule := unknown_rules[rule_index]
	unknown_defaults := object.get(
		unknown_rule,
		"apply_server_side_encryption_by_default",
		[],
	)
	is_array(unknown_defaults)
	count(unknown_defaults) > default_index

	object.get(
		unknown_defaults[default_index],
		"kms_master_key_id",
		false,
	) == true

	violation := enc004_indeterminate_violation(
		config.address,
		"Sensitive S3 bucket KMS compliance cannot be determined because kms_master_key_id is unknown.",
		enc004_key_remediation,
	)
}

# ==================================================
# RDS DB instances and clusters
# ==================================================

enc004_rds_is_supported(rc) if {
	rc.type == "aws_db_instance"
}

enc004_rds_is_supported(rc) if {
	rc.type == "aws_rds_cluster"
}

# Confirmed: Sensitive RDS storage has encryption disabled.
violations contains violation if {
	some rc in input.resource_changes
	enc004_rds_is_supported(rc)
	enc004_is_active(rc)

	after := object.get(rc.change, "after", {})
	enc004_tag_is_sensitive(object.get(after, "tags", null))
	after.storage_encrypted == false

	violation := enc004_confirmed_violation(
		rc.address,
		"Sensitive RDS storage encryption is explicitly disabled and cannot use a customer-managed KMS key.",
		"Enable storage_encrypted and configure an approved customer-managed KMS key ARN.",
	)
}

# Confirmed: Sensitive RDS resource has a missing or unapproved key.
violations contains violation if {
	some rc in input.resource_changes
	enc004_rds_is_supported(rc)
	enc004_is_active(rc)

	after := object.get(rc.change, "after", {})
	enc004_tag_is_sensitive(object.get(after, "tags", null))
	after.storage_encrypted != false

	key := object.get(after, "kms_key_id", null)
	not enc004_attribute_is_unknown(rc, "kms_key_id")
	not enc004_key_is_approved(key)

	violation := enc004_confirmed_violation(
		rc.address,
		"Sensitive RDS resource does not use an approved customer-managed KMS key.",
		enc004_key_remediation,
	)
}

# Indeterminate: Sensitive RDS resource key is unknown.
violations contains violation if {
	some rc in input.resource_changes
	enc004_rds_is_supported(rc)
	enc004_is_active(rc)

	after := object.get(rc.change, "after", {})
	enc004_tag_is_sensitive(object.get(after, "tags", null))
	after.storage_encrypted != false

	enc004_attribute_is_unknown(rc, "kms_key_id")

	violation := enc004_indeterminate_violation(
		rc.address,
		"Sensitive RDS resource KMS compliance cannot be determined because kms_key_id is unknown.",
		enc004_key_remediation,
	)
}

# Unknown Sensitive classification.
violations contains violation if {
	some rc in input.resource_changes
	enc004_rds_is_supported(rc)
	enc004_is_active(rc)

	after := object.get(rc.change, "after", {})
	unknown := object.get(rc.change, "after_unknown", {})

	enc004_classification_is_unknown(unknown, "tags")
	not enc004_tag_is_sensitive(object.get(after, "tags", null))

	violation := enc004_indeterminate_violation(
		rc.address,
		"RDS resource classification cannot be determined because DataClassification is unknown.",
		"Resolve the DataClassification tag and regenerate the Terraform plan.",
	)
}

# aws_rds_cluster_instance is intentionally excluded.
# It inherits its storage encryption and KMS configuration
# from the parent aws_rds_cluster.

# ==================================================
# Conftest adapter
# ==================================================

deny contains result if {
	some violation in violations

	result := object.union(
		violation,
		{"msg": violation.message},
	)
}
