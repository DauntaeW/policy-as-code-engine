# AWS-ENC-002 --- S3 Server-Side Encryption

## 1. Policy Objective

Require an explicitly configured, approved server-side encryption (SSE)
configuration for S3 buckets represented in Terraform plans.

The policy evaluates planned resource changes before infrastructure
deployment. It detects active S3 bucket changes without a matching
Terraform-managed SSE configuration, as well as SSE configurations with
missing, unknown, or unapproved encryption settings.

The policy follows the AWS Policy Catalog classification:

  Field            Value
  ---------------- ------------------------------------
  Policy ID        `AWS-ENC-002`
  Title            S3 Server-Side Encryption
  Severity         `HIGH`
  Category         `ENCRYPTION`
  Status           Implemented and integration-tested
  Policy Version   `1.0`

Approved algorithms are:

-   `AES256` --- SSE-S3.
-   `aws:kms` --- SSE-KMS.
-   `aws:kms:dsse` --- dual-layer server-side encryption with AWS KMS
    keys (DSSE-KMS).

Customer-managed KMS key enforcement is outside this policy and belongs
to `AWS-ENC-004`.

## 2. Terraform Schema Discovery

Schema discovery was performed using HashiCorp AWS provider version
`6.73.0` and Terraform `1.15.8` in the GitHub Actions Terraform schema
lab.

The implementation uses the dedicated resource:

`aws_s3_bucket_server_side_encryption_configuration`

The relevant provider schema is:

  ----------------------------------------------------------------------------------------------------------------------
  Terraform Attribute                                                    Schema Representation   Policy Use
  ---------------------------------------------------------------------- ----------------------- -----------------------
  `bucket`                                                               Required string         Associates the SSE
                                                                                                 configuration with an
                                                                                                 S3 bucket

  `rule`                                                                 Set block, minimum 1    Contains the encryption
                                                                         item                    rule

  `rule[].apply_server_side_encryption_by_default`                       Nested list, maximum 1  Contains the default
                                                                         item                    SSE configuration

  `rule[].apply_server_side_encryption_by_default[].sse_algorithm`       Required string         Determines whether the
                                                                                                 algorithm is approved

  `rule[].apply_server_side_encryption_by_default[].kms_master_key_id`   Optional + computed     Not evaluated by this
                                                                         string                  policy

  `rule[].bucket_key_enabled`                                            Optional + computed     Not evaluated by this
                                                                         Boolean                 policy
  ----------------------------------------------------------------------------------------------------------------------

The schema inspection also identified the older inline
`server_side_encryption_configuration` representation on
`aws_s3_bucket`. That representation is deprecated in the AWS provider
in favor of the dedicated resource.

**Decision:** Implement the modern dedicated resource representation. Do
not add deprecated inline configuration support to this policy's initial
scope. The supported plan paths are validated against actual
Terraform-generated plan JSON.

The schema lab confirmed that the bucket association is available
through the planned `bucket` attribute. Referencing the bucket through
`.bucket` in Terraform fixtures produced a known association in the
inspected plan.

KMS key identifiers and bucket-key settings can remain unknown during
planning. They are not inputs to this policy's allowlist decision.

## 3. Detection Logic

The policy evaluates two resource types:

-   `aws_s3_bucket`
-   `aws_s3_bucket_server_side_encryption_configuration`

The bucket resource provides the bucket identity. The dedicated SSE
resource provides the encryption configuration associated with that
bucket.

### 3.1 Attribute Matrix

  --------------------------------------------------------------------------------------
  Terraform Plan Attribute                           Compliance Decision
  -------------------------------------------------- -----------------------------------
  `aws_s3_bucket.change.after.bucket`                Identifies the planned bucket

  SSE resource `change.after.bucket`                 Associates the SSE configuration
                                                     with a bucket

  SSE resource `change.after.rule`                   Provides the encryption rule
                                                     collection

  `rule[].apply_server_side_encryption_by_default`   Provides the default encryption
                                                     block

  `sse_algorithm`                                    Must match one of the three
                                                     approved algorithms

  `kms_master_key_id`                                Not evaluated; customer-managed key
                                                     enforcement belongs to ENC-004

  `bucket_key_enabled`                               Not evaluated by ENC-002
  --------------------------------------------------------------------------------------

### 3.2 Compliance Classification

  -----------------------------------------------------------------------
  Planned Configuration   Classification          Policy Result
  ----------------------- ----------------------- -----------------------
  `AES256`                Approved                Compliant

  `aws:kms`               Approved                Compliant

  `aws:kms:dsse`          Approved                Compliant

  Known unapproved        Non-compliant           Confirmed violation
  algorithm                                       

  Missing SSE resource    No explicit Terraform   Confirmed violation
  for an active bucket    SSE configuration       
  change                                          

  Missing rule or default Incomplete              Confirmed violation
  encryption block        configuration           

  Missing algorithm       Algorithm not           Confirmed violation
                          configured              

  Unknown bucket          Compliance cannot be    Indeterminate violation
  association, rule, or   established             
  algorithm                                       
  -----------------------------------------------------------------------

The policy matches bucket resources and SSE configuration resources
using the planned bucket name. It does not use Terraform resource
addresses or generated IDs as the association key.

All rules represented in the planned rule collection are evaluated. A
non-compliant rule is not ignored because another rule is compliant.

**Decision:** Require a Terraform-managed SSE configuration with an
explicitly approved algorithm. Do not infer compliance solely from the
fact that AWS may apply default S3 encryption when no explicit SSE
configuration resource is managed by Terraform.

## 4. Change Evaluation

The policy evaluates active planned changes using Terraform resource
actions.

  Planned Action           Evaluation
  ------------------------ ----------------------------------
  `["create"]`             Evaluated
  `["update"]`             Evaluated
  `["delete", "create"]`   Evaluated
  `["create", "delete"]`   Evaluated
  `["delete"]`             Ignored
  `["no-op"]`              Ignored as an independent change

The implementation treats a resource as active when its action list
contains `create` or `update`. Both replacement orderings are therefore
evaluated through the planned `change.after` configuration.

A no-op SSE resource may provide matching context when its associated
bucket has an active change. The no-op SSE resource does not
independently trigger evaluation.

Delete-only SSE resources are ignored. If an active bucket change has no
remaining active matching SSE configuration, the bucket can be reported
as missing explicit encryption configuration.

**Decision:** Evaluate configurations being created, updated, or
replaced. Ignore delete-only and no-op changes as independent policy
subjects, while allowing an unchanged SSE resource to provide
association context for an active bucket change.

## 5. Unknown-Value Handling

Terraform may not determine every attribute during planning. The policy
inspects `change.after_unknown` for the attributes that affect the SSE
decision.

The following conditions are treated as indeterminate:

-   An unknown SSE resource bucket association.
-   An unknown encryption rule collection.
-   An unknown rule entry.
-   An unknown default encryption block.
-   An unknown default encryption block entry.
-   An unknown `sse_algorithm`.

The policy does not treat these conditions as confirmed exposure. The
finding states that encryption compliance cannot be determined and
recommends resolving the relevant value before regenerating the plan.

Unknown `kms_master_key_id` and `bucket_key_enabled` values do not
independently trigger ENC-002 because neither attribute changes whether
the algorithm is in the approved allowlist. Customer-managed key
requirements are handled by ENC-004.

A known unapproved algorithm is a confirmed violation. Unknown unrelated
metadata does not turn that known result into an indeterminate finding.

**Decision:** Fail closed when an unknown value prevents the policy from
determining the bucket association or approved SSE algorithm. Do not
fail on unknown attributes outside the ENC-002 decision.

## 6. Violation Contract

Every violation follows the project's canonical seven-field contract:

  Field           Purpose
  --------------- --------------------------------
  `policy_id`     Unique policy identifier
  `title`         Human-readable policy title
  `severity`      Risk classification
  `category`      Policy domain
  `resource`      Terraform resource address
  `message`       Explanation of the finding
  `remediation`   Actionable corrective guidance

For `AWS-ENC-002`, the policy metadata is:

  Field         Value
  ------------- -----------------------------
  `policy_id`   `AWS-ENC-002`
  `title`       `S3 Server-Side Encryption`
  `severity`    `HIGH`
  `category`    `ENCRYPTION`

The `resource` field identifies the affected Terraform resource address.
Findings for missing bucket configuration identify the `aws_s3_bucket`
resource. Findings for malformed, unapproved, or indeterminate SSE
configuration identify the dedicated SSE configuration resource.

The policy uses the same seven-field structure for confirmed and
indeterminate findings. It does not add policy-specific fields to the
canonical object.

**Decision:** Preserve the shared violation contract. Keep
Conftest-specific output requirements in the adapter rather than
changing the canonical finding.

## 7. Conftest Integration

The policy is implemented in:

`policies/encryption/aws_enc_002.rego`

Unit tests are maintained in:

`policies/encryption/tests/aws_enc_002_test.rego`

The policy uses the shared `main` package and exposes canonical findings
through `violations`.

Conftest requires a `msg` field in deny results. The `deny` adapter uses
`object.union()` to add `msg` from the canonical `message` field without
changing the seven-field violation object.

The encryption policy suite is verified through:

`conftest verify --policy policies/encryption`

Because encryption policies share the `main` package, policy-specific
unit tests filter findings by `policy_id`. This prevents findings from
other encryption policies from contaminating ENC-002 assertions.

**Decision:** Preserve the repository's shared package architecture,
canonical `violations` rule, and Conftest adapter pattern.

## 8. Testing Strategy

### 8.1 Unit Testing

File:

`policies/encryption/tests/aws_enc_002_test.rego`

The ENC-002 unit suite contains 19 test cases covering:

-   Acceptance of `AES256`.
-   Acceptance of `aws:kms`.
-   Acceptance of `aws:kms:dsse`.
-   Detection of a known unapproved algorithm.
-   Detection of a missing algorithm.
-   Detection of a bucket without a matching SSE configuration.
-   Detection of an empty rule collection.
-   Detection of a missing default encryption block.
-   Indeterminate handling of an unknown algorithm.
-   Lifecycle handling for updates and both replacement action
    orderings.
-   Ignoring delete-only and no-op bucket changes.
-   Use of a no-op SSE resource as matching context for an active bucket
    change.
-   Evaluation of multiple rules.
-   Exact seven-field violation contract.
-   Conftest deny adapter output.


**Incomplete unknown-attribute test coverage:** The unit tests
`test_enc002_unknown_kms_key_is_ignored` and
`test_enc002_unknown_bucket_key_setting_is_ignored` currently verify
that compliant configurations produce no ENC-002 findings. However,
they do not explicitly populate the corresponding attributes in
Terraform's `change.after_unknown` structure.

Consequently, these tests do not yet demonstrate that unknown
`kms_master_key_id` and `bucket_key_enabled` values are ignored by
ENC-002. The production policy does not evaluate either attribute;
KMS key enforcement is owned by AWS-ENC-004, while bucket-key
configuration is outside the scope of AWS-ENC-002.

These tests should be strengthened with explicit Terraform plan
fixtures containing unknown values for the respective attributes.
This is a test-coverage gap, not a confirmed production-policy defect.

**GitHub Actions result, run #48:**

-   Encryption policy suite: 39 tests.
-   Result: 39 passed, 0 warnings, 0 failures, 0 exceptions, 0 skipped.
-   Network policy suite: 105 passed, 0 warnings, 0 failures, 0
    exceptions, 0 skipped.

Workflow run:
[46395892211](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/46395892211)

### 8.2 Positive Integration Test

The positive Terraform fixture is maintained at:

`examples/phase-2-schema-lab/`

It contains three approved SSE configurations:

  --------------------------------------------------------------------------------------------------------
  Terraform Resource Address                                           Algorithm
  -------------------------------------------------------------------- -----------------------------------
  `aws_s3_bucket_server_side_encryption_configuration.enc002_aes256`   `AES256`

  `aws_s3_bucket_server_side_encryption_configuration.enc002_kms`      `aws:kms`

  `aws_s3_bucket_server_side_encryption_configuration.enc002_dsse`     `aws:kms:dsse`
  --------------------------------------------------------------------------------------------------------

It also contains an S3 bucket without a dedicated SSE configuration:

`aws_s3_bucket.enc002_missing_encryption`

The fixture includes additional S3 buckets for NET-004 testing. Those
buckets have compliant AES256 SSE configurations so that they do not
produce unrelated ENC-002 findings.

The GitHub Actions positive integration step:

1.  Confirms the Terraform plan JSON exists.
2.  Confirms all three approved algorithms are represented in the plan.
3.  Confirms the missing-encryption bucket probe exists.
4.  Runs Conftest against `policies/encryption`.
5.  Rejects evaluation exceptions.
6.  Filters findings by `AWS-ENC-002`.
7.  Verifies exactly one ENC-002 finding.
8.  Verifies the finding identifies
    `aws_s3_bucket.enc002_missing_encryption`.
9.  Verifies the total encryption finding count is 13, including the 12
    expected ENC-001 findings.

**Observed result:** The workflow verified exactly one AWS-ENC-002
finding for the intentionally non-compliant bucket and completed
successfully.

GitHub Actions run:
[46313635503](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/46313635503)

### 8.3 Negative Integration Test

A separate compliant Terraform fixture is maintained at:

`examples/phase-2-schema-lab-negative/`

It includes three S3 buckets with dedicated SSE configuration resources
using:

-   `AES256`
-   `aws:kms`
-   `aws:kms:dsse`

The negative ENC-002 workflow step:

1.  Confirms the negative Terraform plan JSON exists.
2.  Confirms each of the three approved algorithms is present for its
    expected SSE resource.
3.  Runs normal Conftest enforcement against `policies/encryption`.
4.  Requires Conftest to exit successfully.
5.  Validates that the output is a JSON array.
6.  Rejects evaluation exceptions.
7.  Requires zero encryption policy failures.

No denials are suppressed and no policy exceptions are introduced to
obtain a passing result.

**Observed result, run #48:** The negative ENC-002 integration step
completed successfully. Conftest completed successfully, and the
workflow reported `Negative ENC-002 integration test passed.`

GitHub Actions run:
[46395892211](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/46395892211)

## 9. Enforcement Decisions

The following decisions apply to `AWS-ENC-002`:

1.  Only `AES256`, `aws:kms`, and `aws:kms:dsse` are approved
    algorithms.
2.  An active S3 bucket change must have a matching Terraform-managed
    SSE configuration.
3.  Bucket association is determined by the planned bucket name.
4.  The dedicated `aws_s3_bucket_server_side_encryption_configuration`
    resource is the supported representation.
5.  Missing or malformed rule/default-encryption configuration is a
    confirmed violation when its absence is known.
6.  A known unapproved algorithm is a confirmed violation.
7.  Unknown bucket association, rule structure, default encryption
    structure, or algorithm produces an indeterminate finding.
8.  Unknown KMS key identifiers and bucket-key settings do not
    independently trigger ENC-002.
9.  Create, update, and replacement changes are evaluated; delete-only
    changes are ignored.
10. No-op SSE configuration can provide matching context for an active
    bucket change but is not independently evaluated.
11. All policy violations block CI under the project's initial
    enforcement model.
12. Positive and negative Terraform fixtures remain separate to preserve
    both regression evidence and compliant configuration evidence.

## 10. Scope and Limitations

`AWS-ENC-002` evaluates Terraform plan JSON for:

-   `aws_s3_bucket`
-   `aws_s3_bucket_server_side_encryption_configuration`

The policy does not currently evaluate:

-   The deprecated inline `server_side_encryption_configuration`
    argument on `aws_s3_bucket`.
-   Customer-managed KMS key ownership, key policy, or key approval.
    Those requirements belong to `AWS-ENC-004`.
-   The `bucket_key_enabled` setting.
-   S3 buckets represented by unsupported Terraform resource types or
    configurations outside the documented resource paths.
-   Existing buckets that do not appear as active changes in
    `resource_changes`.
-   Whether AWS default encryption, applied outside the Terraform
    configuration represented in the plan, provides encryption at
    runtime.

The absence of an explicit Terraform SSE configuration resource is
treated as a policy violation for an active bucket change. This is an
IaC enforcement decision; it is not a claim that the bucket will
necessarily store data unencrypted in AWS, because S3 may apply default
encryption independently.


**Plan-wide unknown-association handling:** When an SSE configuration
has an unknown planned bucket association, the policy cannot establish
which active bucket it belongs to. It therefore avoids reporting a
confirmed missing-configuration violation for another bucket in the
same plan. Instead, it emits an indeterminate finding against the
unresolved SSE resource.

This is intentional conservative behavior. It prevents the policy
from asserting that a bucket has no encryption configuration when an
unresolved configuration could belong to that bucket.

A multi-bucket regression test verifies this behavior: one bucket has
a known compliant AES256 configuration, another has no known matching
configuration, and a third SSE configuration has an unknown bucket
association. The expected result is exactly one indeterminate finding
for the unresolved SSE resource, with no confirmed missing-
configuration findings.

The policy cannot identify the unresolved association's target from
the available plan data. Resolving that relationship would require
additional authoritative plan information.

The unit tests named `test_enc002_unknown_kms_key_is_ignored` and
`test_enc002_unknown_bucket_key_setting_is_ignored` currently do not
inject those attributes into `after_unknown`. They should be
strengthened if explicit regression coverage for those unknown fields is
required.

The policy evaluates Terraform plan JSON only. It does not inspect
deployed AWS state, execute `terraform apply`, or create AWS
infrastructure.

**Decision:** Keep the supported resource coverage explicit. Do not
claim runtime-state coverage or behavior for representations that have
not been implemented and tested. Track the cross-bucket
unknown-association behavior and the two incomplete unknown-attribute
tests as follow-up engineering work.

## 11. Final Validation and Completion

  -----------------------------------------------------------------------
  Validation                          Result
  ----------------------------------- -----------------------------------
  AWS provider schema inspection      Passed --- provider `6.73.0`

  Terraform version                   `1.15.8`

  Network policy unit suite, run #48  105/105 passed

  Encryption policy unit suite, run   39/39 passed
  #48                                 

  Positive ENC-002 integration, run   Exactly 1 expected finding verified
  #47                                 

  Negative ENC-002 integration, run   0 policy failures; step passed
  #48                                 

  Negative ENC-002 evaluation         0; step passed
  exceptions                          

  Positive and negative Terraform     Generated successfully in GitHub
  plans                               Actions

  Canonical seven-field violation     Covered by unit tests
  contract                            

  GitHub Actions workflow, run #48    Succeeded
  -----------------------------------------------------------------------

Workflow run #48:
[46395892211](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/46395892211)

**Final status: IMPLEMENTED --- VERSION 1.0; FOLLOW-UP ITEMS
DOCUMENTED**

AWS-ENC-002 establishes the S3 SSE enforcement pattern by evaluating the
dedicated Terraform SSE resource, matching configuration to bucket
names, enforcing an explicit algorithm allowlist, handling plan-time
unknown values deliberately, preserving the shared violation contract,
and validating both non-compliant and compliant Terraform plans in
GitHub Actions.


The cross-bucket unknown-association behavior is covered by a
multi-bucket regression test and uses conservative handling when
Terraform cannot establish the SSE resource's bucket association.

The unknown `kms_master_key_id` and `bucket_key_enabled` test cases
remain test-coverage follow-ups. Their current tests do not explicitly
exercise Terraform plan-time unknown values.

------------------------------------------------------------------------

**Next policy:** `AWS-ENC-003` --- RDS Storage Encryption, as defined in
the AWS Policy Catalog.
