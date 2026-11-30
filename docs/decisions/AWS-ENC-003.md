# AWS-ENC-003 --- RDS Storage Encryption

-   **Policy ID:** `AWS-ENC-003`
-   **Category:** `ENCRYPTION`
-   **Severity:** `HIGH`
-   **Status:** Implemented and validated
-   **Provider:** `hashicorp/aws` `6.73.0`
-   **Terraform:** `1.15.8`
-   **Policy contract:** `1.0`

## 1. Policy Objective

Require storage encryption for supported Amazon RDS resources
represented in Terraform plans.

The policy evaluates:

-   `aws_db_instance`
-   `aws_rds_cluster`

An explicitly disabled storage-encryption setting is a confirmed
violation. When Terraform marks the setting as unknown, the policy
reports an indeterminate finding rather than assuming that the resource
is compliant or definitively unencrypted.

`aws_rds_cluster_instance` is not evaluated independently because its
storage encryption is inherited from the parent cluster. Evaluating the
parent avoids duplicate findings for a control configured at the cluster
level.

Customer-managed KMS key enforcement is outside this policy and belongs
to `AWS-ENC-004`.

## 2. Terraform Schema Discovery

The AWS provider schema was inspected through the GitHub Actions
Terraform workflow using AWS provider `6.73.0`.

  ----------------------------------------------------------------------------
  Resource                     Attribute               Provider schema
  ---------------------------- ----------------------- -----------------------
  `aws_db_instance`            `storage_encrypted`     Boolean, optional

  `aws_rds_cluster`            `storage_encrypted`     Boolean, optional and
                                                       computed

  `aws_rds_cluster_instance`   `storage_encrypted`     Boolean, computed only
  ----------------------------------------------------------------------------

The relevant KMS attributes are separate from the storage-encryption
decision:

-   `aws_db_instance.kms_key_id`: optional and computed
-   `aws_rds_cluster.kms_key_id`: optional and computed
-   `aws_rds_cluster_instance.kms_key_id`: computed only

The schema inspection also confirmed required attributes for the fixture
resources:

-   `aws_db_instance`: `instance_class`
-   `aws_rds_cluster`: `engine`
-   `aws_rds_cluster_instance`: `cluster_identifier`, `engine`, and
    `instance_class`

The workflow's RDS schema inspection completed successfully in run
`46433779570`.

## 3. Detection Logic

The policy reads the planned resource configuration from Terraform plan
JSON, specifically `resource_changes[].change.after.storage_encrypted`
and the corresponding `change.after_unknown.storage_encrypted` marker.

  -----------------------------------------------------------------------
  Planned value           Policy outcome          Rationale
  ----------------------- ----------------------- -----------------------
  `true`                  Compliant               Storage encryption is
                                                  explicitly enabled

  `false`                 Confirmed violation     Storage encryption is
                                                  explicitly disabled

  Known `null`            No finding              The plan does not
                                                  explicitly establish
                                                  encryption as disabled

  Unknown                 Indeterminate finding   Terraform cannot
                                                  establish the final
                                                  encryption setting at
                                                  plan time
  -----------------------------------------------------------------------

The policy does not infer the final encryption state from unrelated
attributes or from KMS key identifiers.

### Violation metadata

-   **Title:** `RDS Storage Encryption`
-   **Policy ID:** `AWS-ENC-003`
-   **Severity:** `HIGH`
-   **Category:** `ENCRYPTION`

Confirmed violation:

-   **Message:** `RDS storage encryption is explicitly disabled.`
-   **Remediation:**
    `Set storage_encrypted = true for the affected RDS resource.`

Indeterminate finding:

-   **Message:**
    `RDS storage encryption compliance cannot be determined because the planned encryption setting is unknown.`
-   **Remediation:**
    `Ensure storage_encrypted is explicitly determined in the Terraform plan and regenerate the plan.`

## 4. Change Evaluation

The policy follows the project's standard Terraform lifecycle handling:

  `change.actions`         Behavior
  ------------------------ -----------------------------------------------------
  `["create"]`             Evaluate planned configuration
  `["update"]`             Evaluate planned configuration
  `["delete", "create"]`   Evaluate replacement configuration
  `["create", "delete"]`   Evaluate replacement configuration
  `["delete"]`             Ignore; no remaining planned resource configuration
  `["no-op"]`              Ignore

For applicable changes, the policy evaluates `change.after`, not the
prior configuration in `change.before`.

Both replacement action orderings are covered by unit tests.

## 5. IPv4/IPv6 Enforcement

Not applicable. AWS-ENC-003 evaluates RDS storage-encryption attributes
and does not inspect network addresses or ingress rules.

## 6. Unknown-Value Handling

The policy inspects `change.after_unknown.storage_encrypted`.

-   A known `false` value is a confirmed violation.
-   An unknown encryption value produces an indeterminate finding.
-   A known `true` value is compliant.
-   A known `null` value without an unknown marker does not
    independently produce a finding.
-   A known `false` value takes precedence over an unknown marker for
    the same attribute; the policy must not emit both a confirmed and
    indeterminate finding for that same condition.
-   Unknown KMS key identifiers do not affect this policy's decision
    because customer-managed key requirements are handled by
    `AWS-ENC-004`.

An indeterminate finding communicates that the plan does not provide
enough information to decide compliance. It does not assert that the RDS
resource is definitively unencrypted.

## 7. Violation Contract

Every finding uses the seven canonical fields defined by Policy
Violation Contract `1.0`:

1.  `policy_id`
2.  `title`
3.  `severity`
4.  `category`
5.  `resource`
6.  `message`
7.  `remediation`

The policy uses `AWS-ENC-003`, `RDS Storage Encryption`, `HIGH`, and
`ENCRYPTION`.

The Conftest adapter adds `msg` for readable denial output without
changing the canonical seven-field violation object. Findings block CI
under the current enforcement model.

## 8. Conftest Integration

The policy is implemented in:

-   `policies/encryption/aws_enc_003.rego`
-   `policies/encryption/tests/aws_enc_003_test.rego`

It follows the existing shared `package main` architecture and exposes
the canonical `violations` rule and Conftest `deny` adapter.

Because encryption policies share the package and their findings
aggregate, policy-specific integration assertions filter results by
`policy_id`. Aggregate encryption finding totals must account for all
enabled encryption policies.

## 9. Testing Strategy

### Unit tests

The ENC-003 test file covers:

-   Encrypted DB instances and RDS clusters.
-   Explicitly disabled DB instances and clusters.
-   Known-null values.
-   Unknown `storage_encrypted` values for both supported resource
    types.
-   Confirmed-violation precedence over unknown state.
-   Unknown KMS values being irrelevant to this policy.
-   `aws_rds_cluster_instance` remaining outside direct evaluation.
-   Unrelated resource types.
-   Create, update, delete-only, no-op, and both replacement orderings.
-   Violation metadata and the exact seven-field contract.
-   Conftest adapter output.

The encryption policy suite reported **61 tests passed, 0 warnings, 0
failures, 0 exceptions, and 0 skipped** in the final validation run.
This is the aggregate encryption suite count, not the ENC-003-only test
count.

### Positive Terraform integration

The positive Terraform fixture contains deliberately non-compliant RDS
cases:

-   `aws_db_instance.enc003_instance_disabled`
-   `aws_rds_cluster.enc003_cluster_disabled`
-   `aws_rds_cluster.enc003_cluster_omitted`, where the planned
    encryption setting is unknown

The integration validates the plan representation and asserts **3
AWS-ENC-003 findings**. The known-null omitted DB instance is not
treated as a violation.

The positive integration step passed in final workflow run
`46451656788`.

### Negative Terraform integration

The independent compliant fixture contains:

-   `aws_db_instance.enc003_instance_compliant`
-   `aws_rds_cluster.enc003_cluster_compliant`

The integration verifies `storage_encrypted = true` for both resources
and runs normal Conftest enforcement. It requires valid JSON, zero
evaluation exceptions, and zero encryption findings.

The negative ENC-003 integration step passed in final workflow run
`46451656788`.

## 10. Enforcement Decisions

-   Explicit `storage_encrypted = false` is denied.
-   An unknown storage-encryption value is reported as indeterminate and
    blocks CI under the current contract.
-   Known `null` is not treated as proof that encryption is disabled.
-   The policy evaluates RDS instances and clusters, not cluster
    instances independently.
-   KMS key ownership and customer-managed key requirements remain the
    responsibility of `AWS-ENC-004`.
-   No exceptions or bypasses are introduced for positive or negative
    integration testing.

These decisions preserve fail-closed behavior where the
security-relevant value is unknown while avoiding unsupported claims
about resources whose planned value is known to be null.

## 11. Scope and Limitations

-   The policy covers Terraform plan changes for `aws_db_instance` and
    `aws_rds_cluster`.
-   `aws_rds_cluster_instance` is not independently evaluated because
    encryption is inherited from the parent cluster.
-   The policy does not enforce customer-managed KMS keys; that is
    assigned to `AWS-ENC-004`.
-   A known `null` value is not interpreted as an explicit disabled
    setting. This policy's detection requirement is specifically to
    detect storage encryption explicitly disabled.
-   The policy evaluates planned changes. It does not independently
    audit existing AWS resources or prove the encryption state of
    resources absent from the plan.
-   No AWS infrastructure is deployed. Terraform plan generation and
    policy integration tests run on GitHub-hosted runners.

## 12. Final Validation and Completion

Final GitHub Actions evidence:

  --------------------------------------------------------------------------------------------------------------------------------
  Evidence                            Result
  ----------------------------------- --------------------------------------------------------------------------------------------
  Workflow run                        [Run #56 ---
                                      `46451656788`](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/46451656788)

  Commit                              `acc11ae344542b6a5a9da963274d3acc4a549c19`

  Network policy tests                105 passed

  Encryption policy tests             61 passed

  Positive ENC-001 integration        Passed

  Positive ENC-002 integration        Passed

  Positive ENC-003 integration        Passed

  Negative NET-004 integration        Passed

  Negative ENC-001 integration        Passed

  Negative ENC-002 integration        Passed

  Negative ENC-003 integration        Passed

  Positive Terraform plan artifact    Uploaded

  Negative Terraform plan artifact    Uploaded

  Overall workflow                    Success
  --------------------------------------------------------------------------------------------------------------------------------

The final run completed all workflow steps successfully. The positive
integration detected the expected non-compliant RDS cases, and the
negative integration accepted the compliant RDS instance and cluster
under normal Conftest enforcement.

**AWS-ENC-003 is complete through all 11 steps of the Policy Development
Standard**, subject to this decision record being reviewed, committed,
and pushed.
