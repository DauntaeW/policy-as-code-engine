# AWS-ENC-005 — EFS Encryption Enforcement

- **Policy ID:** AWS-ENC-005
- **Title:** EFS Encryption Enforcement
- **Category:** ENCRYPTION
- **Severity:** HIGH
- **Target Resource:** `aws_efs_file_system`
- **Status:** Implemented and validated
- **Policy Contract:** Version 1.0

## 1. Policy Objective

AWS-ENC-005 enforces encryption at rest for Terraform-managed Amazon Elastic File System (EFS) file systems.

The policy rejects EFS resources whose planned configuration explicitly disables encryption.

It also fails closed when Terraform cannot determine the planned encryption value.

This control addresses encryption at rest. It does not enforce customer-managed KMS key selection.

### Business and Security Rationale

EFS file systems can contain sensitive application and organizational data. Requiring encryption at rest reduces the risk of unauthorized access to stored data if the underlying storage media or infrastructure is compromised.

The policy provides an automated preventive control before infrastructure deployment.

## 2. Terraform Schema Discovery

The AWS provider schema was inspected through GitHub Actions using:

`terraform providers schema -json`

**Provider:** HashiCorp AWS  
**Provider Version:** 6.73.0

Relevant attributes:

| Attribute | Type | Schema behavior | Policy relevance |
|---|---|---|---|
| `encrypted` | Boolean | Optional + Computed | Determines encryption compliance |
| `kms_key_id` | String | Optional + Computed | Outside policy scope |
| `creation_token` | String | Optional + Computed | Not security-relevant to this policy |

The `encrypted` attribute is the authoritative attribute used by this policy.

The schema inspection alone was not treated as proof of the final planned value. Actual Terraform plan JSON was inspected separately.

## 3. Detection Logic

The policy evaluates `aws_efs_file_system` resources in Terraform plan JSON.

| Planned value | Classification | Result |
|---|---|---|
| `encrypted = true` | Compliant | No violation |
| `encrypted = false` | Confirmed violation | Deny |
| Unknown encryption value | Indeterminate | Deny |
| Unknown KMS key | Irrelevant | No violation |

Confirmed violation message:

`EFS encryption at rest is explicitly disabled.`

Indeterminate message:

`EFS encryption at rest cannot be verified because the planned encryption value is unknown.`

The policy deliberately distinguishes an explicitly unencrypted resource from one whose encryption state cannot yet be determined.

## 4. Change Evaluation

The policy evaluates planned resource configuration through `change.after`.

Lifecycle behavior:

| Terraform action | Behavior |
|---|---|
| `["create"]` | Evaluate |
| `["update"]` | Evaluate |
| `["delete", "create"]` | Evaluate replacement |
| `["create", "delete"]` | Evaluate replacement |
| `["delete"]` | Ignore |
| `["no-op"]` | Ignore |

Delete-only operations do not represent a remaining planned EFS resource configuration.

Both Terraform replacement action orderings are supported.

## 5. IPv4/IPv6 Enforcement

Not applicable.

AWS-ENC-005 evaluates EFS encryption configuration rather than network ingress or address-family exposure.

## 6. Unknown-Value Handling

Terraform can defer resource attribute values until apply.

Actual plan inspection established the following behavior for the EFS fixtures:

- Explicit encryption enabled produced `after.encrypted = true`.
- Explicit encryption disabled produced `after.encrypted = false`.
- Omitted encryption produced `after.encrypted = null` and `after_unknown.encrypted = true`.

The policy treats the third case as indeterminate and fails closed.

Unknown `kms_key_id` values do not produce findings because KMS key selection is outside this policy's scope.

A confirmed `false` value takes precedence over an unknown marker for the same encryption attribute.

This prevents an explicitly disabled encryption setting from being misclassified as merely indeterminate.

## 7. Violation Contract

AWS-ENC-005 follows the shared seven-field canonical violation contract.

| Field | Value |
|---|---|
| `policy_id` | `AWS-ENC-005` |
| `title` | `EFS Encryption Enforcement` |
| `severity` | `HIGH` |
| `category` | `ENCRYPTION` |
| `resource` | Terraform resource address |
| `message` | Explanation of confirmed or indeterminate condition |
| `remediation` | Set `encrypted = true` and regenerate the Terraform plan |

Remediation:

`Set encrypted = true in the aws_efs_file_system resource and regenerate the Terraform plan.`

The policy does not introduce additional canonical fields.

The Conftest adapter adds `msg` using the canonical `message` field without modifying the seven-field violation object.

## 8. Conftest Integration

Implementation:

`policies/encryption/aws_enc_005.rego`

The policy uses the existing shared `package main` architecture.

Its `violations` rule produces canonical findings, while the `deny` adapter exposes findings to Conftest.

Policy-specific results are filtered using `policy_id` in tests to prevent findings from other encryption policies from contaminating assertions.

The policy integrates with the existing encryption policy directory without requiring a separate package or evaluation architecture.

## 9. Testing Strategy

### Unit Testing

Test file:

`policies/encryption/tests/aws_enc_005_test.rego`

Coverage includes:

- Explicitly encrypted EFS.
- Explicitly unencrypted EFS.
- Unknown encryption values.
- Omitted encryption attributes.
- Unknown KMS key values.
- Confirmed violation precedence.
- Unrelated unknown values.
- Non-EFS resource exclusion.
- Create, update, replacement, delete, and no-op lifecycle behavior.
- Multiple EFS resources.
- Seven-field violation contract.
- Conftest adapter behavior.

**Validation result:**

- Conftest verification: 107 tests passed.
- Warnings: 0.
- Failures: 0.
- Exceptions: 0.
- Skipped: 0.

### Positive Integration Testing

The positive integration test uses actual Terraform-generated plan JSON from GitHub-hosted infrastructure.

Three EFS fixtures are evaluated:

1. Explicitly encrypted EFS.
2. Explicitly unencrypted EFS.
3. EFS with encryption omitted.

Expected results:

- Explicitly encrypted EFS produces no finding.
- Explicitly unencrypted EFS produces a confirmed violation.
- Omitted encryption produces an indeterminate finding.
- Exactly two AWS-ENC-005 findings are expected.
- Evaluation exceptions are not permitted.

The integration test also verifies the actual Terraform plan representations before policy evaluation.

### Negative Integration Testing

The negative integration test isolates the explicitly encrypted EFS resource from the Terraform-generated plan.

Normal Conftest enforcement is executed against the isolated plan.

Expected results:

- Exactly one EFS resource is evaluated.
- Encryption is explicitly enabled.
- Conftest exits with code `0`.
- Zero policy findings.
- Zero evaluation exceptions.

No policy denials are suppressed or bypassed.

## 10. Enforcement Decisions

AWS-ENC-005 uses fail-closed enforcement for unknown encryption values.

Both confirmed and indeterminate findings block CI.

This is consistent with the engine's initial enforcement model: all policy violations block evaluation regardless of severity.

The policy does not introduce warning-only behavior or exceptions.

KMS key approval remains the responsibility of AWS-ENC-004 where its sensitive-resource designation applies.

## 11. Scope and Limitations

AWS-ENC-005 currently evaluates Terraform-managed `aws_efs_file_system` resources.

It does not:

- Enforce customer-managed KMS key selection.
- Validate KMS key policies or key rotation.
- Inspect existing EFS resources outside the Terraform plan.
- Perform runtime encryption verification.
- Deploy or modify AWS infrastructure.
- Evaluate resource types outside its defined scope.

Terraform plan evaluation is a preventive control, not proof of runtime infrastructure state.

All integration validation is performed without `terraform apply` or live AWS infrastructure deployment.

## 12. Final Validation and Completion

**GitHub Actions workflow:** `Terraform Policy CI`

### Positive and Negative Integration Evidence

| Validation | Workflow run | Result |
|---|---|---|
| Positive ENC-005 integration | Run #87 | Passed |
| Negative ENC-005 integration | Run #88 | Passed |

**Latest validation commit:**

`613aa9ba565e4c803948229ed16855409c97aa4a`

**Latest GitHub Actions run:**

https://github.com/DauntaeW/policy-as-code-engine/actions/runs/47898207885

Run #88 completed successfully with all 31 workflow steps passing.

The validation included:

- Network policy unit tests.
- Encryption policy unit tests.
- Governance policy unit tests.
- Terraform provider schema inspection.
- Terraform configuration validation.
- Terraform plan generation.
- Positive encryption integration tests.
- Negative encryption integration tests.
- Positive and negative governance integration tests.

### Final Decision

AWS-ENC-005 satisfies the 11-step policy development workflow.

The implementation is tested at both the Rego unit-test and Terraform integration-test layers.

The policy detects explicitly disabled EFS encryption, fails closed when encryption cannot be determined, and accepts explicitly encrypted EFS configurations.

**Decision:** Approved as an implemented and validated policy within the AWS Policy-as-Code Engine.
