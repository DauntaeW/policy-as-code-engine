# AWS-NET-004 — Prevent Public S3 Bucket Exposure

## 1. Policy Metadata

| Field | Value |
|---|---|
| Policy ID | AWS-NET-004 |
| Title | Prevent Public S3 Bucket Exposure |
| Severity | CRITICAL |
| Category | NETWORK |
| Status | Implemented |
| Policy Version | 1.0 |

## 2. Security Objective

Prevent Amazon S3 buckets from being exposed to public access through insecure ACL configurations, bucket policies, or incomplete S3 Public Access Block controls.

The policy evaluates Terraform plan JSON before infrastructure deployment.

It addresses three public exposure mechanisms:

- **Access Control Lists (ACLs)** — public canned ACLs and grants to public or authenticated-user groups.
- **Bucket policies** — Allow statements containing wildcard principals.
- **Public Access Block** — missing or disabled controls at the bucket or account level.

The policy is designed to detect public exposure and configurations where public access protection cannot be conclusively evaluated.

## 3. Terraform Resource Coverage

The policy evaluates these AWS provider resource representations:

| Terraform Resource | Security Configuration |
|---|---|
| `aws_s3_bucket` | Legacy ACL and grant configuration |
| `aws_s3_bucket_acl` | Canned ACLs and access control policy grants |
| `aws_s3_bucket_policy` | Bucket policy statements and principals |
| `aws_s3_bucket_public_access_block` | Bucket-level Public Access Block controls |
| `aws_s3_account_public_access_block` | Account-level Public Access Block controls |

Terraform schema discovery was performed using AWS provider version `6.73.0`.

The schema inspection also included `aws_s3_access_point`, but access-point policy evaluation was not implemented as part of this policy.

## 4. Evaluation Behavior

The policy evaluates planned Terraform resource changes.

For ACL and bucket policy resources, the policy evaluates active changes involving:

- Resource creation.
- Resource updates.
- Replacement operations containing a create action.

Delete-only ACL and bucket policy changes are excluded.

For Public Access Block resources, the policy evaluates:

- Missing or disabled controls during creation or update.
- Unknown security-relevant control values.
- Delete-only operations that remove existing Public Access Block protection.

### 4.1 ACL Detection

The policy identifies the following public canned ACL values:

- `public-read`
- `public-read-write`
- `authenticated-read`

It also detects grants to:

- `http://acs.amazonaws.com/groups/global/AllUsers`
- `http://acs.amazonaws.com/groups/global/AuthenticatedUsers`

Both standalone ACL resources and legacy ACL configuration on `aws_s3_bucket` are evaluated.

A known private canned ACL is accepted.

### 4.2 Bucket Policy Detection

The policy parses the Terraform bucket policy JSON and examines Allow statements.

It detects wildcard principals represented as:

- `"Principal": "*"`
- `"Principal": {"AWS": "*"}`
- `"Principal": {"AWS": ["*"]}`

Wildcard principals in Deny statements do not independently trigger this policy.

Malformed or unknown bucket policy values fail closed because public access cannot be conclusively evaluated.

### 4.3 Public Access Block Enforcement

The policy requires all four S3 Public Access Block controls to be enabled:

| Control | Required Value |
|---|---|
| `block_public_acls` | `true` |
| `ignore_public_acls` | `true` |
| `block_public_policy` | `true` |
| `restrict_public_buckets` | `true` |

The controls are evaluated independently for both bucket-level and account-level resources.

Removing an existing Public Access Block resource is also evaluated when its previous configuration contained enabled protection.

## 5. Unknown-Value Handling

Terraform may not determine all resource attributes during planning.

These unresolved values are represented through `change.after_unknown`.

Ignoring unknown security-relevant values could allow potentially public S3 configurations to pass policy evaluation.

The policy therefore fails closed when relevant values cannot be conclusively evaluated.

| Resource | Unknown-Value Behavior |
|---|---|
| `aws_s3_bucket_acl` | Unknown ACL, grant, or access control policy can produce an indeterminate violation |
| `aws_s3_bucket_policy` | Unknown policy JSON produces an indeterminate violation |
| `aws_s3_bucket_policy` | Malformed policy JSON produces an indeterminate violation |
| Public Access Block resources | Unknown required control produces an indeterminate violation |

A known private canned ACL is sufficient to establish that the configured canned ACL does not grant public access, even when the computed access control policy remains unknown.

Confirmed public exposure takes precedence over an indeterminate result to avoid duplicate reporting.

Unknown unrelated attributes, such as resource IDs and ARNs, do not independently trigger violations.

## 6. Violation Contract

Every violation follows the canonical seven-field contract:

- `policy_id`
- `title`
- `severity`
- `category`
- `resource`
- `message`
- `remediation`

The policy uses:

| Field | Value |
|---|---|
| Policy ID | `AWS-NET-004` |
| Title | `Prevent Public S3 Bucket Exposure` |
| Severity | `CRITICAL` |
| Category | `NETWORK` |

The policy produces actionable messages for confirmed public exposure, incomplete Public Access Block configuration, and indeterminate security configurations.

The shared Conftest adapter exposes the required `msg` field without changing the canonical violation structure.

## 7. Testing Strategy

### Unit Testing

File:

`policies/network/tests/aws_net_004_test.rego`

The NET-004 test suite contains 32 test cases covering:

- Private canned ACL acceptance.
- Public-read ACL detection.
- Public-read-write ACL detection.
- Authenticated-read ACL detection.
- AllUsers and AuthenticatedUsers grant detection.
- Legacy bucket ACL and grant detection.
- Unknown ACL handling.
- Delete-only ACL exclusion.
- Private bucket policy acceptance.
- Wildcard bucket policy detection.
- Wildcard AWS principal detection.
- Wildcard principals in Deny statements.
- Malformed bucket policy handling.
- Unknown bucket policy handling.
- Complete bucket-level Public Access Block acceptance.
- Individual missing Public Access Block control detection.
- Account-level Public Access Block acceptance.
- Unknown Public Access Block control handling.
- Delete-only Public Access Block removal detection.
- ACL update and replacement detection.
- No-op resource exclusion.
- Unrelated unknown attribute handling.
- Canonical seven-field violation contract.
- Correct policy metadata.
- Terraform plan input and Conftest deny integration.
- Private canned ACL acceptance when computed access policy is unknown.

**Results:**
- NET-004 unit tests: 32 test cases.
- Combined network policy suite: 104/104 passed.
- Conftest verification: 104/104 passed.
- No warnings, failures, exceptions, or skipped tests.

### Positive Integration Test

The Terraform schema lab generated an actual Terraform plan from:

`examples/phase-2-schema-lab/`

The configuration intentionally contained insecure S3 configurations, including:

- A public S3 bucket ACL grant.
- A bucket policy containing a wildcard public principal.
- Incomplete bucket-level Public Access Block controls.
- Incomplete account-level Public Access Block controls.

The GitHub Actions workflow executed Conftest against the generated Terraform plan.

**Expected result:** 5 AWS-NET-004 violations.

**Observed result:** 5 AWS-NET-004 violations.

The workflow verified the expected violation count and confirmed that all five expected Terraform resource addresses were reported.

GitHub Actions run: [46173353104](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/46173353104)

**Result:** All five intentionally introduced S3 security violations were detected.

The workflow completed successfully because it explicitly verified the expected policy denials.

### Negative Integration Test

A separate compliant Terraform fixture was maintained at:

`examples/phase-2-schema-lab-negative/`

The fixture uses:

- A private S3 ACL.
- A bucket policy restricted to a specific AWS account principal.
- All four bucket-level Public Access Block controls enabled.
- All four account-level Public Access Block controls enabled.

The workflow generated a fresh Terraform plan and executed normal Conftest enforcement without suppressing or bypassing policy evaluation.

**Expected result:** No policy violations.

**Observed result:** Conftest returned exit code `0`, with zero failures and zero evaluation exceptions.

GitHub Actions run: [46173353104](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/46173353104)

**Result:** The compliant Terraform plan passed without policy violations.

## 8. Design Decisions

1. Evaluate legacy bucket ACL configuration and standalone ACL resources to cover different Terraform resource models.
2. Detect both public canned ACLs and explicit public ACL grants.
3. Inspect bucket policy Allow statements for wildcard principals rather than treating every wildcard principal as public exposure.
4. Require all four S3 Public Access Block controls to be enabled at both bucket and account levels.
5. Fail closed when security-relevant ACL, bucket policy, or Public Access Block values cannot be conclusively evaluated.
6. Allow a known private canned ACL to establish compliance even when its computed access control policy remains unknown.
7. Detect removal of existing Public Access Block protection.
8. Exclude delete-only ACL changes and no-op operations from active ACL evaluation.
9. Preserve the canonical seven-field violation contract and use the shared Conftest adapter.
10. Maintain separate positive and negative Terraform fixtures so intentionally insecure regression scenarios remain unchanged while compliant configurations are independently validated.
11. Verify the expected positive violation count and resource addresses in CI rather than treating any Conftest failure as sufficient evidence.

## 9. Limitations

This policy focuses on S3 bucket ACLs, bucket policies, and Public Access Block configuration represented by the supported Terraform resources.

It does not independently evaluate:

- S3 Access Point policies.
- Whether an AWS account's effective organization-level controls prevent public access.
- Cross-resource relationships that require correlating every bucket configuration with its associated protection resources.
- IAM identity policies and all possible principal permission paths.
- Whether a restricted AWS principal is operationally trusted or authorized.
- Application-level authorization or data access behavior.

A specific AWS account principal is not treated as a wildcard public principal by this policy.

Enabling all four Public Access Block controls is required by this policy, but the presence of those controls alone does not establish that every possible S3 access path is secure.

## 10. Final Acceptance

AWS-NET-004 is accepted after successful unit, positive integration, and negative integration testing.

| Validation | Result |
|---|---|
| OPA syntax and policy validation | Passed |
| NET-004 unit tests | 32 test cases |
| Combined network policy unit tests | 104/104 passed |
| Conftest verification | 104/104 passed |
| Positive integration test | 5 violations detected |
| Expected resource addresses | All 5 verified |
| Negative integration test | 0 violations |
| Evaluation exceptions | 0 |
| Canonical violation contract | Verified |

**Final status: IMPLEMENTED — VERSION 1.0**

AWS-NET-004 extends the network policy engine beyond security group ingress controls by evaluating S3 bucket-level public exposure through ACLs, bucket policies, and Public Access Block configuration.

---

**Next policy:** `AWS-ENC-001` — as defined in the AWS Policy Catalog.