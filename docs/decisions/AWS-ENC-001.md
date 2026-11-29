# AWS-ENC-001 — EBS Encryption Enforcement

## 1. Policy Objective

Require encryption for AWS Elastic Block Store (EBS) volumes represented in Terraform plans.

The policy evaluates planned resource changes before infrastructure deployment. It detects EBS configurations where encryption is explicitly disabled and configurations where encryption is missing, null, or cannot be established from the planned value.

The policy follows the AWS Policy Catalog classification:

| Field | Value |
|---|---|
| Policy ID | `AWS-ENC-001` |
| Title | EBS Encryption Enforcement |
| Severity | `HIGH` |
| Category | `ENCRYPTION` |
| Status | Implemented and validated |
| Policy Version | `1.0` |

## 2. Terraform Schema Discovery

Schema discovery was performed using HashiCorp AWS provider version `6.73.0` and Terraform `1.15.8` in the GitHub Actions Terraform schema lab.

The policy covers four Terraform resource types and six EBS encryption configuration paths.

| Terraform Resource | Configuration Path | Planned Value Representation |
|---|---|---|
| `aws_ebs_volume` | `encrypted` | Boolean |
| `aws_instance` | `root_block_device[].encrypted` | Boolean |
| `aws_instance` | `ebs_block_device[].encrypted` | Boolean |
| `aws_launch_configuration` | `root_block_device[].encrypted` | Boolean |
| `aws_launch_configuration` | `ebs_block_device[].encrypted` | Boolean |
| `aws_launch_template` | `block_device_mappings[].ebs[].encrypted` | String |

The provider schema reports the `encrypted` attribute as optional and computed for the standalone EBS volume and the EC2/launch-configuration device blocks. The launch-template EBS mapping represents `encrypted` as an optional string.

Actual Terraform plan JSON was inspected rather than relying on HCL syntax alone. In particular, the launch-template encryption value is serialized as the string `"true"` or `"false"`.

The schema lab also showed that KMS key identifiers may remain unknown during planning. KMS key selection is not evaluated by this policy; customer-managed key enforcement is addressed separately by `AWS-ENC-004`.

**Decision:** Evaluate each supported resource path using its actual Terraform plan representation. Accept both Boolean and string representations where the provider uses them.

## 3. Detection Logic

The policy classifies the planned encryption value as follows:

| Planned Value | Classification | Policy Result |
|---|---|---|
| `true` | Explicitly encrypted | Compliant |
| `"true"` | Explicitly encrypted | Compliant |
| `false` | Explicitly unencrypted | Confirmed violation |
| `"false"` | Explicitly unencrypted | Confirmed violation |
| `null` | Not established | Indeterminate violation |
| Missing value | Not established | Indeterminate violation |
| Unknown planned value represented without a known `after` value | Not established | Indeterminate violation |

Confirmed violations use a message stating that EBS encryption is explicitly disabled.

Indeterminate violations use a separate message stating that encryption is not explicitly enabled because the planned value is unknown or absent. The policy does not describe an unknown value as confirmed unencrypted storage.

Each device is evaluated independently. For example, an EC2 instance with an explicitly unencrypted additional EBS device and a separate device whose encryption value is unknown can produce separate findings.

**Decision:** Require an explicit affirmative encryption value in the planned resource configuration. Distinguish confirmed `false` values from missing or indeterminate values so that the finding accurately describes the evidence.

## 4. Change Evaluation

The policy evaluates active resource changes using Terraform plan actions.

| Planned Action | Evaluation |
|---|---|
| Create | Evaluated |
| Update | Evaluated |
| Replacement containing a create action | Evaluated |
| Delete-only | Ignored |
| No-op | Ignored |

The implementation treats a resource as active when its action list contains `create` or `update`. Replacement operations are therefore evaluated through their create action.

**Decision:** Evaluate resource configurations that are being created or updated. Do not report a new encryption violation for delete-only or no-op changes.

## 5. Unknown-Value Handling

Terraform may not know all resource attribute values during planning. The policy handles the encryption value based on the planned `change.after` representation.

The policy treats the following as indeterminate:

- An absent `encrypted` attribute.
- An explicit `null` value.
- A value that is not recognized as explicit Boolean `true`, Boolean `false`, string `"true"`, or string `"false"`.

The policy does not treat unrelated unknown metadata as an encryption violation. For example, an unknown `kms_key_id` does not independently trigger `AWS-ENC-001` when the planned encryption value is explicitly `true`.

The policy evaluates device entries independently. A missing encryption value on one represented device does not cause a separate device with explicit encryption enabled to be reported.

The current implementation evaluates device entries present in the planned nested block collections. It does not independently infer an omitted entire nested device block as a violation. That behavior is not claimed as tested coverage.

**Decision:** Fail closed for an evaluated EBS device when its encryption value is not explicitly established as enabled. Keep KMS-key selection outside this policy because it belongs to `AWS-ENC-004`.

## 6. Violation Contract

Every violation follows the project's canonical seven-field contract:

| Field | Purpose |
|---|---|
| `policy_id` | Unique policy identifier |
| `title` | Human-readable policy title |
| `severity` | Risk classification |
| `category` | Policy domain |
| `resource` | Terraform resource address |
| `message` | Explanation of the finding |
| `remediation` | Actionable corrective guidance |

For `AWS-ENC-001`, the policy metadata is:

| Field | Value |
|---|---|
| `policy_id` | `AWS-ENC-001` |
| `title` | `EBS Encryption Enforcement` |
| `severity` | `HIGH` |
| `category` | `ENCRYPTION` |

The `resource` field identifies the Terraform resource address. The message and remediation identify the affected EBS device path, such as `root_block_device[0]` or `block_device_mappings[0].ebs[0]`.

Confirmed and indeterminate findings use the same seven-field structure.

**Decision:** Preserve the canonical contract across both finding classifications. Do not add device-specific fields to the contract.

## 7. Conftest Integration

The policy is implemented in:

`policies/encryption/aws_enc_001.rego`

It uses the shared `main` package and exposes canonical findings through `violations`.

Conftest requires a `msg` field in deny results. The policy's `deny` adapter uses `object.union()` to add `msg` from the canonical `message` field without changing the seven-field violation object.

The encryption policy is tested independently through:

`conftest verify --policy policies/encryption`

The workflow also runs the network policy suite separately. Findings are filtered by `policy_id` in the positive integration assertion so that policy-specific counts remain deterministic in the shared package architecture.

**Decision:** Keep policy findings independent of Conftest-specific output requirements and preserve the repository's shared package and adapter pattern.

## 8. Testing Strategy

### 8.1 Unit Testing

File:

`policies/encryption/tests/aws_enc_001_test.rego`

The unit suite covers:

- All six supported EBS encryption paths.
- Boolean `true` and string `"true"` acceptance.
- Boolean `false` and string `"false"` detection.
- Missing, null, and unknown encryption values.
- Confirmed versus indeterminate finding messages.
- Independent evaluation of multiple devices.
- Unknown root-device values alongside compliant additional devices.
- Unknown KMS metadata without an `AWS-ENC-001` finding.
- Resource lifecycle behavior.
- The canonical seven-field violation contract.
- Conftest deny adapter output.

**GitHub Actions result, run #35:**

- Encryption policy unit tests: 19 tests.
- Result: 19 passed, 0 warnings, 0 failures, 0 exceptions, 0 skipped.
- Network policy unit tests: 105 passed, 0 warnings, 0 failures, 0 exceptions, 0 skipped.

Workflow run: [46256305106](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/46256305106)

### 8.2 Positive Integration Test

The positive Terraform fixture is maintained at:

`examples/phase-2-schema-lab/`

It contains deliberately non-compliant EBS configurations with encryption explicitly disabled or omitted across the supported resource types.

The GitHub Actions workflow:

1. Initializes and validates the Terraform fixture.
2. Generates a Terraform plan and converts it to plan JSON.
3. Runs Conftest against `policies/encryption`.
4. Verifies the expected `AWS-ENC-001` policy identifier.
5. Verifies exactly 12 findings.
6. Verifies the expected finding count for each of the eight Terraform resource addresses.
7. Rejects evaluation exceptions and unexpected additional failures.

The 12 expected findings are distributed as follows:

| Terraform Resource Address | Expected Findings |
|---|---:|
| `aws_ebs_volume.enc001_standalone_false` | 1 |
| `aws_instance.enc001_instance_false` | 2 |
| `aws_launch_configuration.enc001_legacy_false` | 2 |
| `aws_launch_template.enc001_template_false` | 1 |
| `aws_ebs_volume.enc001_standalone_omitted` | 1 |
| `aws_instance.enc001_instance_omitted` | 2 |
| `aws_launch_configuration.enc001_legacy_omitted` | 2 |
| `aws_launch_template.enc001_template_omitted` | 1 |
| **Total** | **12** |

**Observed result:** The workflow verified all 12 expected `AWS-ENC-001` findings and completed successfully.

GitHub Actions run: [46210927955](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/46210927955)

### 8.3 Negative Integration Test

A separate compliant Terraform fixture is maintained at:

`examples/phase-2-schema-lab-negative/`

It includes compliant EBS encryption configurations for:

- `aws_ebs_volume`
- `aws_instance` root and additional EBS devices
- `aws_launch_configuration` root and additional EBS devices
- `aws_launch_template` EBS block-device mappings

The workflow generates a fresh Terraform plan from this fixture during the negative NET-004 integration step. The negative ENC-001 step then evaluates that same fresh plan JSON using normal Conftest enforcement against `policies/encryption`.

The negative ENC-001 step verifies:

- The plan JSON exists and is non-empty.
- Conftest produces valid JSON.
- There are zero evaluation exceptions.
- There are zero policy failures.

No denials are suppressed and no policy exceptions are introduced to obtain a passing result.

**Observed result:** The negative ENC-001 integration step passed with zero evaluation exceptions and zero policy failures.

GitHub Actions run: [46256305106](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/46256305106)

## 9. Enforcement Decisions

The following decisions apply to `AWS-ENC-001`:

1. Explicit Boolean `true` and string `"true"` values are compliant.
2. Explicit Boolean `false` and string `"false"` values are confirmed violations.
3. Missing, null, or otherwise unestablished encryption values produce indeterminate violations for evaluated device entries.
4. Confirmed and indeterminate findings use distinct messages.
5. Each represented EBS device is evaluated independently.
6. Create, update, and replacement operations containing a create action are evaluated.
7. Delete-only and no-op operations are ignored.
8. Unknown KMS key metadata does not independently trigger this policy.
9. All policy violations remain blocking under the project's initial enforcement model.
10. Positive and negative Terraform fixtures remain separate so regression cases are preserved while compliant configurations are independently validated.

## 10. Scope and Limitations

`AWS-ENC-001` evaluates EBS encryption settings represented by the six supported Terraform plan paths documented in Section 2.

It does not independently evaluate:

- Customer-managed KMS key selection or key policy. Those requirements belong to `AWS-ENC-004`.
- S3 server-side encryption. That requirement belongs to `AWS-ENC-002`.
- RDS storage encryption. That requirement belongs to `AWS-ENC-003`.
- Whether account-level EBS encryption-by-default settings guarantee encryption outside the explicit resource configuration evaluated here.
- Entirely omitted nested device blocks as a separate finding; this behavior is not covered by the current implementation or test evidence.
- EBS resources represented by Terraform resource types or modules outside the explicitly supported paths.

The policy evaluates Terraform plan JSON, not deployed AWS state. It does not execute `terraform apply` or create AWS infrastructure.

**Decision:** Keep the policy's supported resource coverage explicit. Do not claim coverage for resource types, account-level controls, or omitted nested blocks that have not been implemented and tested.

## 11. Final Validation and Completion

| Validation | Result |
|---|---|
| AWS provider schema inspection | Passed — provider `6.73.0` |
| Terraform version | `1.15.8` |
| OPA/Conftest encryption unit suite | 19/19 passed |
| Network policy unit suite in CI | 105/105 passed |
| Positive ENC-001 integration | 12 expected findings verified |
| Negative ENC-001 integration | 0 policy failures |
| Negative ENC-001 evaluation exceptions | 0 |
| Positive and negative Terraform plans | Generated successfully |
| Canonical seven-field violation contract | Covered by unit tests |
| GitHub Actions workflow | Run #35 succeeded |

**Final status: IMPLEMENTED — VERSION 1.0**

AWS-ENC-001 establishes the encryption policy implementation pattern for subsequent encryption controls by grounding evaluation in actual provider schema and Terraform plan JSON, distinguishing confirmed violations from indeterminate values, preserving the shared violation contract, and validating both deliberately non-compliant and compliant Terraform plans in CI.

---

**Next policy:** `AWS-ENC-002` — S3 Server-Side Encryption, as defined in the AWS Policy Catalog.
