package main

import rego.v1

# ==================================================
# AWS-ENC-001 — EBS Encryption Enforcement
#
# Scope:
#   aws_ebs_volume.encrypted
#   aws_instance.root_block_device[].encrypted
#   aws_instance.ebs_block_device[].encrypted
#   aws_launch_configuration.root_block_device[].encrypted
#   aws_launch_configuration.ebs_block_device[].encrypted
#   aws_launch_template.block_device_mappings[].ebs[].encrypted
#
# Explicit true  = compliant
# Explicit false = confirmed violation
# Null / missing / unknown = indeterminate violation
#
# Delete-only and no-op actions are ignored.
# ==================================================

# --------------------------------------------------
# Lifecycle handling
# --------------------------------------------------

# Create and replacement actions.
enc001_is_active(resource) if {
	change := object.get(resource, "change", {})
	actions := object.get(change, "actions", [])
	"create" in actions
}

# In-place updates.
enc001_is_active(resource) if {
	change := object.get(resource, "change", {})
	actions := object.get(change, "actions", [])
	"update" in actions
}

# --------------------------------------------------
# Encryption value classification
# --------------------------------------------------

enc001_is_encrypted(value) if {
	value == true
}

enc001_is_encrypted(value) if {
	value == "true"
}

enc001_is_unencrypted(value) if {
	value == false
}

enc001_is_unencrypted(value) if {
	value == "false"
}

# --------------------------------------------------
# Canonical violation builders
# --------------------------------------------------

enc001_confirmed_violation(address, device_path) := {
	"policy_id": "AWS-ENC-001",
	"title": "EBS Encryption Enforcement",
	"severity": "HIGH",
	"category": "ENCRYPTION",
	"resource": address,
	"message": sprintf(
		"EBS encryption is explicitly disabled for %s.",
		[device_path],
	),
	"remediation": sprintf(
		"Set encrypted = true for %s in the affected resource configuration.",
		[device_path],
	),
}

enc001_indeterminate_violation(address, device_path) := {
	"policy_id": "AWS-ENC-001",
	"title": "EBS Encryption Enforcement",
	"severity": "HIGH",
	"category": "ENCRYPTION",
	"resource": address,
	"message": sprintf(
		"EBS encryption is not explicitly enabled for %s because its planned value is unknown or absent.",
		[device_path],
	),
	"remediation": sprintf(
		"Explicitly configure encrypted = true for %s and regenerate the Terraform plan.",
		[device_path],
	),
}

# --------------------------------------------------
# Standalone EBS volumes
# --------------------------------------------------

# Explicitly unencrypted.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_ebs_volume"
	enc001_is_active(rc)

	after := object.get(rc.change, "after", {})
	encrypted := object.get(after, "encrypted", null)

	enc001_is_unencrypted(encrypted)

	violation := enc001_confirmed_violation(
		rc.address,
		"the EBS volume",
	)
}

# Unknown, null, or missing encryption configuration.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_ebs_volume"
	enc001_is_active(rc)

	after := object.get(rc.change, "after", {})
	encrypted := object.get(after, "encrypted", null)

	not enc001_is_encrypted(encrypted)
	not enc001_is_unencrypted(encrypted)

	violation := enc001_indeterminate_violation(
		rc.address,
		"the EBS volume",
	)
}

# --------------------------------------------------
# EC2 instances — root block devices
# --------------------------------------------------

# Explicitly unencrypted root device.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	enc001_is_active(rc)

	after := object.get(rc.change, "after", {})
	devices := object.get(after, "root_block_device", [])

	some i
	device := devices[i]
	encrypted := object.get(device, "encrypted", null)

	enc001_is_unencrypted(encrypted)

	device_path := sprintf("root_block_device[%d]", [i])

	violation := enc001_confirmed_violation(
		rc.address,
		device_path,
	)
}

# Unknown, null, or missing root-device encryption.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	enc001_is_active(rc)

	after := object.get(rc.change, "after", {})
	devices := object.get(after, "root_block_device", [])

	some i
	device := devices[i]
	encrypted := object.get(device, "encrypted", null)

	not enc001_is_encrypted(encrypted)
	not enc001_is_unencrypted(encrypted)

	device_path := sprintf("root_block_device[%d]", [i])

	violation := enc001_indeterminate_violation(
		rc.address,
		device_path,
	)
}

# --------------------------------------------------
# EC2 instances — additional EBS block devices
# --------------------------------------------------

# Explicitly unencrypted additional device.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	enc001_is_active(rc)

	after := object.get(rc.change, "after", {})
	devices := object.get(after, "ebs_block_device", [])

	some i
	device := devices[i]
	encrypted := object.get(device, "encrypted", null)

	enc001_is_unencrypted(encrypted)

	device_path := sprintf("ebs_block_device[%d]", [i])

	violation := enc001_confirmed_violation(
		rc.address,
		device_path,
	)
}

# Unknown, null, or missing additional-device encryption.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	enc001_is_active(rc)

	after := object.get(rc.change, "after", {})
	devices := object.get(after, "ebs_block_device", [])

	some i
	device := devices[i]
	encrypted := object.get(device, "encrypted", null)

	not enc001_is_encrypted(encrypted)
	not enc001_is_unencrypted(encrypted)

	device_path := sprintf("ebs_block_device[%d]", [i])

	violation := enc001_indeterminate_violation(
		rc.address,
		device_path,
	)
}

# --------------------------------------------------
# Launch configurations — root block devices
# --------------------------------------------------

# Explicitly unencrypted root device.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_launch_configuration"
	enc001_is_active(rc)

	after := object.get(rc.change, "after", {})
	devices := object.get(after, "root_block_device", [])

	some i
	device := devices[i]
	encrypted := object.get(device, "encrypted", null)

	enc001_is_unencrypted(encrypted)

	device_path := sprintf("root_block_device[%d]", [i])

	violation := enc001_confirmed_violation(
		rc.address,
		device_path,
	)
}

# Unknown, null, or missing root-device encryption.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_launch_configuration"
	enc001_is_active(rc)

	after := object.get(rc.change, "after", {})
	devices := object.get(after, "root_block_device", [])

	some i
	device := devices[i]
	encrypted := object.get(device, "encrypted", null)

	not enc001_is_encrypted(encrypted)
	not enc001_is_unencrypted(encrypted)

	device_path := sprintf("root_block_device[%d]", [i])

	violation := enc001_indeterminate_violation(
		rc.address,
		device_path,
	)
}

# --------------------------------------------------
# Launch configurations — additional EBS devices
# --------------------------------------------------

# Explicitly unencrypted additional device.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_launch_configuration"
	enc001_is_active(rc)

	after := object.get(rc.change, "after", {})
	devices := object.get(after, "ebs_block_device", [])

	some i
	device := devices[i]
	encrypted := object.get(device, "encrypted", null)

	enc001_is_unencrypted(encrypted)

	device_path := sprintf("ebs_block_device[%d]", [i])

	violation := enc001_confirmed_violation(
		rc.address,
		device_path,
	)
}

# Unknown, null, or missing additional-device encryption.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_launch_configuration"
	enc001_is_active(rc)

	after := object.get(rc.change, "after", {})
	devices := object.get(after, "ebs_block_device", [])

	some i
	device := devices[i]
	encrypted := object.get(device, "encrypted", null)

	not enc001_is_encrypted(encrypted)
	not enc001_is_unencrypted(encrypted)

	device_path := sprintf("ebs_block_device[%d]", [i])

	violation := enc001_indeterminate_violation(
		rc.address,
		device_path,
	)
}

# --------------------------------------------------
# Launch templates — EBS block-device mappings
# --------------------------------------------------

# Explicitly unencrypted mapped EBS device.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_launch_template"
	enc001_is_active(rc)

	after := object.get(rc.change, "after", {})
	mappings := object.get(after, "block_device_mappings", [])

	some mapping_index
	mapping := mappings[mapping_index]

	devices := object.get(mapping, "ebs", [])

	some device_index
	device := devices[device_index]
	encrypted := object.get(device, "encrypted", null)

	enc001_is_unencrypted(encrypted)

	device_path := sprintf(
		"block_device_mappings[%d].ebs[%d]",
		[mapping_index, device_index],
	)

	violation := enc001_confirmed_violation(
		rc.address,
		device_path,
	)
}

# Unknown, null, or missing mapped EBS encryption.
violations contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_launch_template"
	enc001_is_active(rc)

	after := object.get(rc.change, "after", {})
	mappings := object.get(after, "block_device_mappings", [])

	some mapping_index
	mapping := mappings[mapping_index]

	devices := object.get(mapping, "ebs", [])

	some device_index
	device := devices[device_index]
	encrypted := object.get(device, "encrypted", null)

	not enc001_is_encrypted(encrypted)
	not enc001_is_unencrypted(encrypted)

	device_path := sprintf(
		"block_device_mappings[%d].ebs[%d]",
		[mapping_index, device_index],
	)

	violation := enc001_indeterminate_violation(
		rc.address,
		device_path,
	)
}

# --------------------------------------------------
# Conftest adapter
# --------------------------------------------------

deny contains result if {
	some violation in violations

	result := object.union(
		violation,
		{"msg": violation.message},
	)
}
