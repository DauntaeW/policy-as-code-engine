package main

import rego.v1

# ==================================================
# AWS-ENC-002 — S3 Server-Side Encryption
#
# Approved algorithms:
#   AES256
#   aws:kms
#   aws:kms:dsse
#
# Scope:
#   aws_s3_bucket
#   aws_s3_bucket_server_side_encryption_configuration
#
# No-op SSE resources may provide matching context for
# an active bucket change. They do not independently
# trigger evaluation.
#
# Delete-only resources are ignored.
# ==================================================

# --------------------------------------------------
# Lifecycle handling
# --------------------------------------------------

enc002_is_active(rc) if {
	change := object.get(rc, "change", {})
	actions := object.get(change, "actions", [])
	"create" in actions
}

enc002_is_active(rc) if {
	change := object.get(rc, "change", {})
	actions := object.get(change, "actions", [])
	"update" in actions
}

enc002_is_delete_only(rc) if {
	change := object.get(rc, "change", {})
	actions := object.get(change, "actions", [])
	actions == ["delete"]
}

# --------------------------------------------------
# Bucket association
# --------------------------------------------------

enc002_bucket_association_unknown(rc) if {
	change := object.get(rc, "change", {})
	after := object.get(change, "after", {})
	bucket := object.get(after, "bucket", null)

	not is_string(bucket)
}

enc002_bucket_association_unknown(rc) if {
	change := object.get(rc, "change", {})
	unknown := object.get(change, "after_unknown", {})

	object.get(unknown, "bucket", false) == true
}

# An unresolved SSE association could belong to any active
# bucket in the plan. Without a known bucket association,
# the policy cannot conclusively report missing encryption
# configuration for another bucket.
enc002_has_unresolved_sse_association if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc002_is_delete_only(config)

	enc002_bucket_association_unknown(config)
}

enc002_has_matching_config(bucket_name) if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc002_is_delete_only(config)

	change := object.get(config, "change", {})
	after := object.get(change, "after", {})

	after.bucket == bucket_name
}

# --------------------------------------------------
# Determine when an SSE configuration is evaluated
# --------------------------------------------------

# Active SSE configurations are always evaluated.
enc002_config_is_evaluated(config) if {
	enc002_is_active(config)
}

# A no-op SSE configuration is evaluated as context
# when its associated bucket has an active change.
enc002_config_is_evaluated(config) if {
	change := object.get(config, "change", {})
	after := object.get(change, "after", {})
	bucket_name := object.get(after, "bucket", null)

	is_string(bucket_name)

	some bucket in input.resource_changes
	bucket.type == "aws_s3_bucket"
	enc002_is_active(bucket)

	bucket_change := object.get(bucket, "change", {})
	bucket_after := object.get(bucket_change, "after", {})

	bucket_after.bucket == bucket_name
}

# An unknown SSE bucket association is evaluated when
# an active bucket change exists. Its relationship cannot
# be conclusively determined.
enc002_config_is_evaluated(config) if {
	enc002_bucket_association_unknown(config)

	some bucket in input.resource_changes
	bucket.type == "aws_s3_bucket"
	enc002_is_active(bucket)
}

# --------------------------------------------------
# Approved algorithms
# --------------------------------------------------

enc002_is_approved_algorithm(value) if {
	value == "AES256"
}

enc002_is_approved_algorithm(value) if {
	value == "aws:kms"
}

enc002_is_approved_algorithm(value) if {
	value == "aws:kms:dsse"
}

# --------------------------------------------------
# Unknown-value detection
# --------------------------------------------------

enc002_rule_collection_unknown(rc) if {
	change := object.get(rc, "change", {})
	unknown := object.get(change, "after_unknown", {})

	object.get(unknown, "rule", false) == true
}

enc002_rule_item_unknown(rc, rule_index) if {
	change := object.get(rc, "change", {})
	unknown := object.get(change, "after_unknown", {})
	unknown_rules := object.get(unknown, "rule", [])

	is_array(unknown_rules)
	count(unknown_rules) > rule_index

	unknown_rule := unknown_rules[rule_index]
	unknown_rule == true
}

enc002_default_collection_unknown(rc, rule_index) if {
	change := object.get(rc, "change", {})
	unknown := object.get(change, "after_unknown", {})
	unknown_rules := object.get(unknown, "rule", [])

	is_array(unknown_rules)
	count(unknown_rules) > rule_index

	unknown_rule := unknown_rules[rule_index]

	object.get(
		unknown_rule,
		"apply_server_side_encryption_by_default",
		false,
	) == true
}

enc002_default_item_unknown(rc, rule_index, default_index) if {
	change := object.get(rc, "change", {})
	unknown := object.get(change, "after_unknown", {})
	unknown_rules := object.get(unknown, "rule", [])

	is_array(unknown_rules)
	count(unknown_rules) > rule_index

	unknown_rule := unknown_rules[rule_index]
	defaults_unknown := object.get(
		unknown_rule,
		"apply_server_side_encryption_by_default",
		[],
	)

	is_array(defaults_unknown)
	count(defaults_unknown) > default_index

	default_unknown := defaults_unknown[default_index]
	default_unknown == true
}

enc002_algorithm_unknown(rc, rule_index, default_index) if {
	change := object.get(rc, "change", {})
	unknown := object.get(change, "after_unknown", {})
	unknown_rules := object.get(unknown, "rule", [])

	is_array(unknown_rules)
	count(unknown_rules) > rule_index

	unknown_rule := unknown_rules[rule_index]
	defaults_unknown := object.get(
		unknown_rule,
		"apply_server_side_encryption_by_default",
		[],
	)

	is_array(defaults_unknown)
	count(defaults_unknown) > default_index

	default_unknown := defaults_unknown[default_index]

	object.get(default_unknown, "sse_algorithm", false) == true
}

# --------------------------------------------------
# Canonical violation builders
# --------------------------------------------------

enc002_confirmed_violation(address, message, remediation) := {
	"policy_id": "AWS-ENC-002",
	"title": "S3 Server-Side Encryption",
	"severity": "HIGH",
	"category": "ENCRYPTION",
	"resource": address,
	"message": message,
	"remediation": remediation,
}

enc002_indeterminate_violation(address, message, remediation) := {
	"policy_id": "AWS-ENC-002",
	"title": "S3 Server-Side Encryption",
	"severity": "HIGH",
	"category": "ENCRYPTION",
	"resource": address,
	"message": message,
	"remediation": remediation,
}

# --------------------------------------------------
# Missing bucket encryption configuration
# --------------------------------------------------

violations contains violation if {
	some bucket in input.resource_changes
	bucket.type == "aws_s3_bucket"
	enc002_is_active(bucket)

	change := object.get(bucket, "change", {})
	after := object.get(change, "after", {})
	bucket_name := object.get(after, "bucket", null)

	not is_string(bucket_name)

	violation := enc002_indeterminate_violation(
		bucket.address,
		"S3 bucket encryption compliance cannot be determined because its planned bucket association is unknown.",
		"Resolve the bucket name and regenerate the Terraform plan.",
	)
}

violations contains violation if {
	some bucket in input.resource_changes
	bucket.type == "aws_s3_bucket"
	enc002_is_active(bucket)

	change := object.get(bucket, "change", {})
	after := object.get(change, "after", {})
	bucket_name := object.get(after, "bucket", null)

	is_string(bucket_name)

	not enc002_has_matching_config(bucket_name)

	# An unknown SSE association prevents us from
	# conclusively declaring that this bucket has no config.
	not enc002_has_unresolved_sse_association

	violation := enc002_confirmed_violation(
		bucket.address,
		"S3 bucket does not have an explicitly configured server-side encryption configuration in Terraform.",
		"Add an aws_s3_bucket_server_side_encryption_configuration resource for this bucket and configure an approved SSE algorithm: AES256, aws:kms, or aws:kms:dsse.",
	)
}

# --------------------------------------------------
# Unknown SSE bucket association
# --------------------------------------------------

violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc002_is_delete_only(config)
	enc002_config_is_evaluated(config)

	enc002_bucket_association_unknown(config)

	violation := enc002_indeterminate_violation(
		config.address,
		"S3 encryption compliance cannot be determined because the planned bucket association is unknown.",
		"Resolve the bucket association and regenerate the Terraform plan.",
	)
}

# --------------------------------------------------
# Missing or unknown rule collection
# --------------------------------------------------

violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc002_is_delete_only(config)
	enc002_config_is_evaluated(config)

	change := object.get(config, "change", {})
	after := object.get(change, "after", {})
	rules := object.get(after, "rule", [])

	enc002_rule_collection_unknown(config)

	violation := enc002_indeterminate_violation(
		config.address,
		"S3 encryption compliance cannot be determined because the planned encryption rule collection is unknown.",
		"Provide a known encryption rule and regenerate the Terraform plan.",
	)
}

violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc002_is_delete_only(config)
	enc002_config_is_evaluated(config)

	change := object.get(config, "change", {})
	after := object.get(change, "after", {})
	rules := object.get(after, "rule", [])

	not enc002_rule_collection_unknown(config)

	not is_array(rules)

	violation := enc002_confirmed_violation(
		config.address,
		"S3 encryption configuration is missing a valid encryption rule.",
		"Configure a rule containing apply_server_side_encryption_by_default and an approved sse_algorithm.",
	)
}

violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc002_is_delete_only(config)
	enc002_config_is_evaluated(config)

	change := object.get(config, "change", {})
	after := object.get(change, "after", {})
	rules := object.get(after, "rule", [])

	is_array(rules)
	count(rules) == 0

	not enc002_rule_collection_unknown(config)

	violation := enc002_confirmed_violation(
		config.address,
		"S3 encryption configuration contains no encryption rules.",
		"Configure a rule containing apply_server_side_encryption_by_default and an approved sse_algorithm.",
	)
}

# --------------------------------------------------
# Evaluate each encryption rule
# --------------------------------------------------

# Unknown rule entry.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc002_is_delete_only(config)
	enc002_config_is_evaluated(config)

	change := object.get(config, "change", {})
	after := object.get(change, "after", {})
	rules := object.get(after, "rule", [])

	is_array(rules)
	some rule_index, _ in rules

	enc002_rule_item_unknown(config, rule_index)

	violation := enc002_indeterminate_violation(
		config.address,
		"S3 encryption compliance cannot be determined because an encryption rule is unknown.",
		"Provide a known encryption rule and regenerate the Terraform plan.",
	)
}

# Missing default-encryption block.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc002_is_delete_only(config)
	enc002_config_is_evaluated(config)

	change := object.get(config, "change", {})
	after := object.get(change, "after", {})
	rules := object.get(after, "rule", [])

	is_array(rules)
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

	not enc002_rule_item_unknown(config, rule_index)
	not enc002_default_collection_unknown(config, rule_index)

	violation := enc002_confirmed_violation(
		config.address,
		"S3 encryption rule is missing its default server-side encryption configuration.",
		"Add apply_server_side_encryption_by_default with an approved sse_algorithm.",
	)
}

# Unknown default-encryption block.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc002_is_delete_only(config)
	enc002_config_is_evaluated(config)

	change := object.get(config, "change", {})
	after := object.get(change, "after", {})
	rules := object.get(after, "rule", [])

	is_array(rules)
	some rule_index, _ in rules

	enc002_default_collection_unknown(config, rule_index)

	violation := enc002_indeterminate_violation(
		config.address,
		"S3 encryption compliance cannot be determined because the default encryption configuration is unknown.",
		"Provide a known default encryption configuration and regenerate the Terraform plan.",
	)
}

# --------------------------------------------------
# Evaluate each default encryption block
# --------------------------------------------------

# Unknown default-encryption block entry.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc002_is_delete_only(config)
	enc002_config_is_evaluated(config)

	change := object.get(config, "change", {})
	after := object.get(change, "after", {})
	rules := object.get(after, "rule", [])

	is_array(rules)
	some rule_index
	rule_index < count(rules)

	rule := rules[rule_index]
	defaults := object.get(
		rule,
		"apply_server_side_encryption_by_default",
		[],
	)

	is_array(defaults)
	some default_index, _ in defaults

	enc002_default_item_unknown(
		config,
		rule_index,
		default_index,
	)

	violation := enc002_indeterminate_violation(
		config.address,
		"S3 encryption compliance cannot be determined because a default encryption block is unknown.",
		"Provide a known default encryption block and regenerate the Terraform plan.",
	)
}

# Missing SSE algorithm.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc002_is_delete_only(config)
	enc002_config_is_evaluated(config)

	change := object.get(config, "change", {})
	after := object.get(change, "after", {})
	rules := object.get(after, "rule", [])

	is_array(rules)
	some rule_index
	rule_index < count(rules)

	rule := rules[rule_index]
	defaults := object.get(
		rule,
		"apply_server_side_encryption_by_default",
		[],
	)

	is_array(defaults)
	some default_index
	default_index < count(defaults)

	default_block := defaults[default_index]
	algorithm := object.get(default_block, "sse_algorithm", null)

	algorithm == null

	not enc002_rule_item_unknown(config, rule_index)
	not enc002_default_collection_unknown(config, rule_index)
	not enc002_default_item_unknown(
		config,
		rule_index,
		default_index,
	)
	not enc002_algorithm_unknown(
		config,
		rule_index,
		default_index,
	)

	violation := enc002_confirmed_violation(
		config.address,
		"S3 encryption configuration is missing its server-side encryption algorithm.",
		"Set sse_algorithm to AES256, aws:kms, or aws:kms:dsse.",
	)
}

# Unknown SSE algorithm.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc002_is_delete_only(config)
	enc002_config_is_evaluated(config)

	change := object.get(config, "change", {})
	after := object.get(change, "after", {})
	rules := object.get(after, "rule", [])

	is_array(rules)
	some rule_index
	rule_index < count(rules)

	rule := rules[rule_index]
	defaults := object.get(
		rule,
		"apply_server_side_encryption_by_default",
		[],
	)

	is_array(defaults)
	some default_index, _ in defaults

	enc002_algorithm_unknown(
		config,
		rule_index,
		default_index,
	)

	violation := enc002_indeterminate_violation(
		config.address,
		"S3 encryption compliance cannot be determined because the planned sse_algorithm is unknown.",
		"Resolve sse_algorithm to AES256, aws:kms, or aws:kms:dsse and regenerate the Terraform plan.",
	)
}

# Known but unapproved SSE algorithm.
violations contains violation if {
	some config in input.resource_changes
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	not enc002_is_delete_only(config)
	enc002_config_is_evaluated(config)

	change := object.get(config, "change", {})
	after := object.get(change, "after", {})
	rules := object.get(after, "rule", [])

	is_array(rules)
	some rule_index
	rule_index < count(rules)

	rule := rules[rule_index]
	defaults := object.get(
		rule,
		"apply_server_side_encryption_by_default",
		[],
	)

	is_array(defaults)
	some default_index
	default_index < count(defaults)

	default_block := defaults[default_index]
	algorithm := object.get(default_block, "sse_algorithm", null)

	algorithm != null
	not enc002_is_approved_algorithm(algorithm)

	not enc002_rule_item_unknown(config, rule_index)
	not enc002_default_collection_unknown(config, rule_index)
	not enc002_default_item_unknown(
		config,
		rule_index,
		default_index,
	)
	not enc002_algorithm_unknown(
		config,
		rule_index,
		default_index,
	)

	violation := enc002_confirmed_violation(
		config.address,
		"S3 bucket uses an unapproved server-side encryption algorithm.",
		"Configure sse_algorithm as AES256, aws:kms, or aws:kms:dsse.",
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
