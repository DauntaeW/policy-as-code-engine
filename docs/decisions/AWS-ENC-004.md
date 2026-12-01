# AWS-ENC-004 — Customer-Managed KMS Enforcement

**Policy ID:** AWS-ENC-004  
**Severity:** HIGH  
**Category:** ENCRYPTION  
**Status:** Implemented and validated  
**Provider:** HashiCorp AWS 6.73.0  
**Terraform:** 1.15.8  
**Policy Engine:** Open Policy Agent (OPA) / Conftest

---

## 1. Policy Objective

AWS-ENC-004 requires designated sensitive AWS resources to use explicitly approved customer-managed AWS KMS keys.

A resource is designated sensitive through the Terraform tag:

```hcl
DataClassification = "Sensitive"
```

The policy evaluates Terraform plan JSON and identifies sensitive resources that:

- Use a KMS key not included in the approved key allowlist.
- Lack an explicitly approved customer-managed KMS key configuration.
- Have security-relevant key or classification values that cannot be determined at plan time.

The policy uses an explicit allowlist of full KMS key ARNs to establish organizational approval.

The policy is designed to prevent sensitive infrastructure from relying on unapproved encryption keys.

## 2. Terraform Schema Discovery

Provider schema discovery was performed using AWS provider 6.73.0 through the GitHub Actions hosted runner.

The following resource groups were selected.

| Resource | Classification attribute | KMS attribute |
|---|---|---|
| `aws_ebs_volume` | `tags` | `kms_key_id` |
| `aws_instance` | `volume_tags`, device-level `tags` | Nested `kms_key_id` |
| `aws_launch_template` | Volume `tag_specifications[].tags` | Nested EBS `kms_key_id` |
| `aws_s3_bucket` | `tags` | Associated SSE configuration |
| `aws_db_instance` | `tags` | `kms_key_id` |
| `aws_rds_cluster` | `tags` | `kms_key_id` |

### Additional schema decisions

**EBS volumes**

- `aws_ebs_volume.kms_key_id` is optional and computed.
- Encryption state is evaluated separately by AWS-ENC-001.

**EC2 instances**

- `volume_tags` applies classification to attached EBS volumes.
- `root_block_device[].tags` and `ebs_block_device[].tags` support device-level classification.
- KMS values are evaluated independently for each device.

**Launch templates**

- Only volume tag specifications are used to identify sensitive EBS volumes.
- EBS KMS configuration is evaluated through `block_device_mappings[].ebs[].kms_key_id`.

**S3**

- Bucket classification is read from `aws_s3_bucket.tags`.
- Encryption configuration is evaluated through `aws_s3_bucket_server_side_encryption_configuration`.
- Bucket association uses the configuration resource's `bucket` attribute.

**RDS**

- `aws_db_instance` and `aws_rds_cluster` are evaluated independently.
- `aws_rds_cluster_instance` is excluded because storage encryption and KMS configuration are inherited from the parent cluster.

**Excluded resource**

`aws_launch_configuration` is excluded because its schema does not expose a configurable KMS key attribute for this policy.

## 3. Detection Logic

The policy uses an external YAML data source:

`policies/encryption/data/kms_approved_keys.yaml`

Example:

```yaml
kms:
  approved_customer_managed_key_arns:
    - arn:aws:kms:us-east-1:111122223333:key/11111111-1111-1111-1111-111111111111
```

Only exact full key ARN matches are accepted.

KMS aliases are not accepted. This avoids relying on alias resolution or alias reassignment when evaluating planned configuration.

### Classification and key decisions

| Condition | Policy result |
|---|---|
| Resource is not designated Sensitive | No finding |
| Sensitive resource uses an approved key ARN | Compliant |
| Sensitive resource uses an unapproved key ARN | Confirmed violation |
| Sensitive resource has a known missing key configuration | Confirmed violation |
| Relevant key ARN is unknown | Indeterminate violation |
| Sensitive classification is unknown | Indeterminate violation |

### Resource-specific enforcement

**EBS volumes**

Sensitive standalone EBS volumes must use an approved `kms_key_id`.

**EC2 instance EBS devices**

The policy evaluates root and additional EBS devices independently.

A Sensitive designation from either `volume_tags` or the applicable device-level tags makes the device subject to enforcement.

**Launch templates**

Sensitive volume tag specifications require explicit EBS block-device mappings with approved KMS keys.

Each EBS mapping is evaluated independently.

**S3**

Sensitive buckets require an active explicit server-side encryption configuration.

The policy accepts:

- `aws:kms`
- `aws:kms:dsse`

Both require an approved `kms_master_key_id`.

`AES256` is not sufficient for this policy because it does not establish use of an approved customer-managed KMS key.

**RDS**

Sensitive DB instances and clusters require approved `kms_key_id` values.

AWS-ENC-003 owns the separate requirement that RDS storage encryption must be enabled. AWS-ENC-004 avoids duplicating that finding when `storage_encrypted` is explicitly false.

## 4. Change Evaluation

The policy evaluates planned resource changes using `change.after`.

| Terraform action | Evaluation |
|---|---|
| `["create"]` | Evaluate |
| `["update"]` | Evaluate |
| `["delete", "create"]` | Evaluate replacement |
| `["create", "delete"]` | Evaluate replacement |
| `["delete"]` | Ignore |
| `["no-op"]` | Ignore unless required as matching context |

S3 uses additional cross-resource evaluation to associate bucket resources with their encryption configuration.

The policy also handles deletion of an SSE configuration while its Sensitive bucket remains. That condition is treated as a missing encryption configuration.

## 5. IPv4/IPv6 Enforcement

Not applicable.

AWS-ENC-004 evaluates encryption key configuration and resource classification rather than network addressing.

## 6. Unknown-Value Handling

The policy inspects Terraform's `change.after_unknown` data.

Unknown values are handled according to whether they affect the encryption decision.

### Confirmed violations

A known key ARN that is not in the approved allowlist produces a confirmed violation.

A known missing key configuration also produces a confirmed violation.

### Indeterminate violations

The policy produces indeterminate findings when:

- A relevant KMS key ARN is unknown.
- Sensitive classification cannot be determined.
- An EC2 EBS device configuration is unknown.
- A launch template EBS mapping or key is unknown.
- An S3 encryption algorithm or key is unknown.
- An S3 configuration's bucket association is unknown.

### Irrelevant unknown values

Unknown attributes that cannot affect the KMS decision do not automatically produce findings.

### Precedence

Confirmed violations take precedence over indeterminate findings for the same evaluated condition.

EC2 EBS devices are evaluated independently so an unknown key on one device does not suppress a confirmed violation on another.

For S3, an unresolved configuration-to-bucket association can make the missing-configuration decision ambiguous. The policy conservatively avoids asserting that a Sensitive bucket lacks configuration while an unresolved association could belong to it.

## 7. Violation Contract

AWS-ENC-004 follows the project's seven-field canonical violation contract.

| Field | Value |
|---|---|
| `policy_id` | `AWS-ENC-004` |
| `title` | Customer-Managed KMS Enforcement |
| `severity` | HIGH |
| `category` | ENCRYPTION |
| `resource` | Terraform resource address |
| `message` | Confirmed violation or indeterminate condition |
| `remediation` | Configure an explicitly approved customer-managed KMS key ARN |

The canonical violation object contains exactly seven fields.

The Conftest adapter adds `msg` for compatibility without changing the canonical violation object.

All policy violations block CI.

## 8. Conftest Integration

The policy is integrated into the existing encryption policy directory:

`policies/encryption/aws_enc_004.rego`

External policy data is loaded through:

```bash
conftest test tfplan.json \
  --policy policies/encryption \
  --data policies/encryption/data
```

Unit verification uses:

```bash
conftest verify \
  --policy policies/encryption \
  --data policies/encryption/data
```

The workflow uses Conftest 0.71.1.

No live AWS deployment is required.

## 9. Testing Strategy

### Unit testing

ENC-004 tests cover:

- Approved and unapproved EBS keys.
- Missing and unknown EBS keys.
- Unknown classification.
- EC2 volume-level and device-level classification.
- Approved, unapproved, missing, and unknown launch template keys.
- S3 approved and unapproved keys.
- S3 AES256 rejection.
- Missing S3 encryption configuration.
- Unknown S3 algorithm, key, and bucket association.
- RDS DB instance and cluster enforcement.
- RDS encryption ownership with AWS-ENC-003.
- Excluded RDS cluster instances.
- Create, update, replacement, delete-only, and no-op behavior.
- Irrelevant unknown attributes.
- Confirmed violation precedence.
- Seven-field violation contract.
- Conftest adapter compatibility.

The complete encryption policy test suite passed **93/93 tests**.

The network policy test suite also passed **105/105 tests**.

### Positive Terraform integration

The intentionally noncompliant fixture is located at:

`examples/phase-2-schema-lab/`

The integration test verifies:

- Eight expected AWS-ENC-004 findings.
- Exact expected Terraform resource addresses.
- Six approved-key fixtures produce no AWS-ENC-004 findings.
- Expected Conftest policy-denial exit code.
- Zero evaluation exceptions.
- Twenty-four aggregate encryption findings across AWS-ENC-001 through AWS-ENC-004.

### Negative Terraform integration

The compliant fixture is located at:

`examples/phase-2-schema-lab-negative/`

The integration test verifies:

- Sensitive resources have approved key ARNs.
- EC2 root and additional EBS devices have approved keys.
- Launch template volume mappings have approved keys.
- S3 encryption configuration is associated with its bucket and uses an approved key.
- RDS DB instances and clusters have approved keys.
- Conftest returns exit code zero.
- Zero AWS-ENC-004 findings.
- Zero aggregate encryption findings.
- Zero evaluation exceptions.

## 10. Enforcement Decisions

The following design decisions were adopted:

1. An explicit key ARN allowlist establishes organizational approval.
2. Full key ARNs are required instead of aliases.
3. Policy data is maintained separately from Rego logic.
4. Sensitive classification is determined through `DataClassification=Sensitive`.
5. EC2 EBS devices are evaluated independently.
6. S3 bucket and SSE resources are correlated through the bucket name.
7. RDS cluster instances inherit the parent cluster's encryption decision.
8. AWS-ENC-003 owns disabled RDS storage encryption findings.
9. Unknown security-relevant values fail closed through indeterminate findings.
10. All confirmed and indeterminate policy findings block CI.

The allowlist is an organizational trust decision. Terraform plan evaluation alone does not independently verify the real AWS KMS key's ownership, key state, or key policy.

The test ARN is a placeholder used for policy validation. It is not evidence of an existing AWS KMS key.

## 11. Scope and Limitations

AWS-ENC-004 evaluates Terraform-managed resources represented in the plan.

It does not:

- Query AWS KMS to independently verify key ownership or state.
- Validate KMS key policies or grants.
- Verify that an allowlisted key is enabled or usable.
- Evaluate resources outside the supported resource groups.
- Independently evaluate `aws_rds_cluster_instance`.
- Prove that a non-allowlisted key is AWS-managed.

A key ARN that is not allowlisted is classified as unapproved. It is not automatically classified as AWS-managed.

The allowlist requires controlled governance and maintenance outside the Rego policy.

S3 cross-resource evaluation depends on relevant bucket and encryption configuration changes being represented in the plan. An unchanged bucket absent from `resource_changes` may limit the policy's ability to establish its classification.

The policy does not deploy infrastructure or perform `terraform apply`.

## 12. Final Validation and Completion

**GitHub Actions run:** #68  
**Run ID:** `46666156127`  
**Commit:** `9b0cada4c03cd9e78b5c7f8950a7f623ce777bd0`  
**Result:** Success

Validation evidence:

| Validation | Result |
|---|---:|
| Network unit tests | 105/105 passed |
| Encryption unit tests | 93/93 passed |
| Positive ENC-004 integration | Passed |
| Positive expected findings | 8 |
| Approved positive fixtures | 6, no ENC-004 findings |
| Negative ENC-004 integration | Passed |
| Negative ENC-004 findings | 0 |
| Evaluation exceptions | 0 |
| GitHub Actions workflow steps | 25/25 succeeded |

Both Terraform plan artifacts were uploaded successfully by the workflow.

**Final status:** AWS-ENC-004 completed all 11 policy development steps and passed unit, positive integration, and negative integration validation.