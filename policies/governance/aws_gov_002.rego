package main

import rego.v1

# AWS-GOV-002 — Resource Naming Convention
#
# Full name:
# ^[a-z0-9]+(-[a-z0-9]+)*$
#
# Prefix:
# ^[a-z0-9]+(-[a-z0-9]+)*-?$
#
# These are RE2-compatible equivalents of the approved
# patterns. Go/RE2 does not support non-capturing groups.

gov002_full_name_pattern := "^[a-z0-9]+(-[a-z0-9]+)*$"

gov002_prefix_pattern := "^[a-z0-9]+(-[a-z0-9]+)*-?$"

# --------------------------------------------------
# Resource-specific name attributes
# --------------------------------------------------

gov002_name_attribute("aws_launch_template") := "name"
gov002_name_attribute("aws_s3_bucket") := "bucket"
gov002_name_attribute("aws_db_instance") := "identifier"
gov002_name_attribute("aws_rds_cluster") := "cluster_identifier"
gov002_name_attribute("aws_security_group") := "name"

gov002_prefix_attribute("aws_launch_template") := "name_prefix"
gov002_prefix_attribute("aws_s3_bucket") := "bucket_prefix"
gov002_prefix_attribute("aws_db_instance") := "identifier_prefix"
gov002_prefix_attribute("aws_rds_cluster") := "cluster_identifier_prefix"
gov002_prefix_attribute("aws_security_group") := "name_prefix"

gov002_name_or_prefix_unknown(unknown, name_key, prefix_key) if {
	object.get(unknown, name_key, false) == true
}

gov002_name_or_prefix_unknown(unknown, name_key, prefix_key) if {
	object.get(unknown, prefix_key, false) == true
}

# --------------------------------------------------
# EC2 and EBS Name tag unknown detection
# --------------------------------------------------

gov002_tag_name_unknown(rc) if {
	unknown := gov_after_unknown(rc)
	gov_tag_map_unknown(unknown)
}

gov002_tag_name_unknown(rc) if {
	unknown := gov_after_unknown(rc)
	tags := gov_tags(gov_after(rc))

	not gov_tag_map_unknown(unknown)
	"Name" in object.keys(tags)
	gov_tag_key_unknown(unknown, "Name")

	not is_string(tags.Name)
}

gov002_tag_name_unknown(rc) if {
	unknown := gov_after_unknown(rc)
	tags := gov_tags(gov_after(rc))

	not gov_tag_map_unknown(unknown)
	not "Name" in object.keys(tags)
	gov_tag_key_unknown(unknown, "Name")
}

# --------------------------------------------------
# Candidate name representations
# --------------------------------------------------

gov002_candidates(rc) := {candidate |
	candidate := gov002_candidate(rc)
}

# EBS and EC2 use the explicit Name tag.
gov002_candidate(rc) := candidate if {
	rc.type in {
		"aws_ebs_volume",
		"aws_instance",
	}

	after := gov_after(rc)
	unknown := gov_after_unknown(rc)
	tags := gov_tags(after)

	not gov_tag_map_unknown(unknown)
	"Name" in object.keys(tags)

	not gov002_tag_name_unknown(rc)

	candidate := {
		"kind": "full",
		"value": tags.Name,
	}
}

# EBS and EC2: Name tag cannot be determined.
gov002_candidate(rc) := {"kind": "unknown"} if {
	rc.type in {
		"aws_ebs_volume",
		"aws_instance",
	}

	gov002_tag_name_unknown(rc)
}

# EBS and EC2: Name tag is known to be absent.
gov002_candidate(rc) := {"kind": "missing"} if {
	rc.type in {
		"aws_ebs_volume",
		"aws_instance",
	}

	after := gov_after(rc)
	unknown := gov_after_unknown(rc)
	tags := gov_tags(after)

	not gov_tag_map_unknown(unknown)
	not "Name" in object.keys(tags)
	not gov_tag_key_unknown(unknown, "Name")
}

# Other supported resources: explicit name.
gov002_candidate(rc) := candidate if {
	rc.type in {
		"aws_launch_template",
		"aws_s3_bucket",
		"aws_db_instance",
		"aws_rds_cluster",
		"aws_security_group",
	}

	after := gov_after(rc)
	name_key := gov002_name_attribute(rc.type)
	name := object.get(after, name_key, null)

	is_string(name)

	candidate := {
		"kind": "full",
		"value": name,
	}
}

# Other supported resources: configured prefix.
gov002_candidate(rc) := candidate if {
	rc.type in {
		"aws_launch_template",
		"aws_s3_bucket",
		"aws_db_instance",
		"aws_rds_cluster",
		"aws_security_group",
	}

	after := gov_after(rc)
	name_key := gov002_name_attribute(rc.type)
	prefix_key := gov002_prefix_attribute(rc.type)

	name := object.get(after, name_key, null)
	prefix := object.get(after, prefix_key, null)

	not is_string(name)
	is_string(prefix)

	candidate := {
		"kind": "prefix",
		"value": prefix,
	}
}

# Other supported resources: name or prefix is unknown.
gov002_candidate(rc) := {"kind": "unknown"} if {
	rc.type in {
		"aws_launch_template",
		"aws_s3_bucket",
		"aws_db_instance",
		"aws_rds_cluster",
		"aws_security_group",
	}

	after := gov_after(rc)
	unknown := gov_after_unknown(rc)

	name_key := gov002_name_attribute(rc.type)
	prefix_key := gov002_prefix_attribute(rc.type)

	name := object.get(after, name_key, null)
	prefix := object.get(after, prefix_key, null)

	not is_string(name)
	not is_string(prefix)

	gov002_name_or_prefix_unknown(
		unknown,
		name_key,
		prefix_key,
	)
}

# Other supported resources: no configured name or prefix.
gov002_candidate(rc) := {"kind": "missing"} if {
	rc.type in {
		"aws_launch_template",
		"aws_s3_bucket",
		"aws_db_instance",
		"aws_rds_cluster",
		"aws_security_group",
	}

	after := gov_after(rc)
	unknown := gov_after_unknown(rc)

	name_key := gov002_name_attribute(rc.type)
	prefix_key := gov002_prefix_attribute(rc.type)

	name := object.get(after, name_key, null)
	prefix := object.get(after, prefix_key, null)

	not is_string(name)
	not is_string(prefix)

	object.get(unknown, name_key, false) != true
	object.get(unknown, prefix_key, false) != true
}

# --------------------------------------------------
# Confirmed violations — invalid complete names
# --------------------------------------------------

violations contains violation if {
	some rc in input.resource_changes

	gov_is_supported_resource(rc)
	gov_is_active(rc)

	some candidate in gov002_candidates(rc)
	candidate.kind == "full"

	not is_string(candidate.value)

	violation := gov_violation(
		"AWS-GOV-002",
		"Resource Naming Convention",
		"LOW",
		rc.address,
		"Resource Name tag or naming attribute is not a valid string.",
		"Configure a lowercase kebab-case resource name.",
	)
}

violations contains violation if {
	some rc in input.resource_changes

	gov_is_supported_resource(rc)
	gov_is_active(rc)

	some candidate in gov002_candidates(rc)
	candidate.kind == "full"

	is_string(candidate.value)
	not regex.match(
		gov002_full_name_pattern,
		candidate.value,
	)

	violation := gov_violation(
		"AWS-GOV-002",
		"Resource Naming Convention",
		"LOW",
		rc.address,
		sprintf(
			"Resource name '%s' does not comply with lowercase kebab-case naming.",
			[candidate.value],
		),
		"Rename the resource using lowercase letters, numbers, and single hyphens. The name must start and end with an alphanumeric character.",
	)
}

# --------------------------------------------------
# Confirmed violations — invalid prefixes
# --------------------------------------------------

violations contains violation if {
	some rc in input.resource_changes

	gov_is_supported_resource(rc)
	gov_is_active(rc)

	some candidate in gov002_candidates(rc)
	candidate.kind == "prefix"

	not regex.match(
		gov002_prefix_pattern,
		candidate.value,
	)

	violation := gov_violation(
		"AWS-GOV-002",
		"Resource Naming Convention",
		"LOW",
		rc.address,
		sprintf(
			"Configured resource name prefix '%s' does not comply with lowercase kebab-case naming.",
			[candidate.value],
		),
		"Use a lowercase kebab-case prefix containing alphanumeric segments separated by single hyphens. A trailing hyphen is permitted.",
	)
}

# --------------------------------------------------
# Confirmed missing naming configuration
# --------------------------------------------------

violations contains violation if {
	some rc in input.resource_changes

	gov_is_supported_resource(rc)
	gov_is_active(rc)

	some candidate in gov002_candidates(rc)
	candidate.kind == "missing"

	violation := gov_violation(
		"AWS-GOV-002",
		"Resource Naming Convention",
		"LOW",
		rc.address,
		"No explicit resource name or naming prefix is configured.",
		"Configure a compliant resource name or a valid lowercase kebab-case naming prefix.",
	)
}

# --------------------------------------------------
# Indeterminate naming configuration
# --------------------------------------------------

violations contains violation if {
	some rc in input.resource_changes

	gov_is_supported_resource(rc)
	gov_is_active(rc)

	some candidate in gov002_candidates(rc)
	candidate.kind == "unknown"

	violation := gov_violation(
		"AWS-GOV-002",
		"Resource Naming Convention",
		"LOW",
		rc.address,
		"Resource naming compliance cannot be determined because the planned name or prefix is unknown.",
		"Configure a known, compliant resource name or naming prefix and regenerate the Terraform plan.",
	)
}
