# AWS Policy Catalog

- **Status:** Approved for implementation
- **Catalog Version:** 1.1
- **Policy Count:** 13
- **Cloud Provider:** AWS

## 1. Purpose

This catalog defines the security and governance controls enforced by the AWS Policy-as-Code Engine.

Each policy has a unique identifier, defined severity, enforcement objective, and required positive and negative test scenarios.

## 2. Network Security Policies

### AWS-NET-001 — Unrestricted SSH Ingress

- **Severity:** HIGH
- **Category:** NETWORK
- **Target:** AWS security groups
- **Requirement:** Deny inbound SSH traffic on TCP port 22 from unrestricted IPv4 or IPv6 CIDRs.
- **Detection:** `0.0.0.0/0` and `::/0`.
- **Positive test:** SSH ingress restricted to an approved private CIDR.
- **Negative test:** SSH ingress permitted from `0.0.0.0/0` or `::/0`.

### AWS-NET-002 — Unrestricted RDP Ingress

- **Severity:** HIGH
- **Category:** NETWORK
- **Target:** AWS security groups
- **Requirement:** Deny inbound RDP traffic on TCP port 3389 from unrestricted IPv4 or IPv6 CIDRs.
- **Detection:** `0.0.0.0/0` and `::/0`.
- **Positive test:** RDP ingress restricted to an approved private CIDR.
- **Negative test:** RDP ingress permitted from an unrestricted CIDR.

### AWS-NET-003 — Public Database Port Exposure

- **Severity:** HIGH
- **Category:** NETWORK
- **Target:** AWS security groups
- **Requirement:** Deny unrestricted inbound access to common database ports.
- **Initial ports:** PostgreSQL 5432, MySQL 3306, Microsoft SQL Server 1433.
- **Detection:** Unrestricted IPv4 or IPv6 ingress on the specified ports.
- **Positive test:** Database ingress restricted to approved application subnets.
- **Negative test:** Database ingress permitted from `0.0.0.0/0` or `::/0`.

### AWS-NET-004 — Public S3 Bucket Exposure

- **Severity:** CRITICAL
- **Category:** NETWORK
- **Target:** S3 bucket ACLs, bucket policies, and public access block configuration.
- **Requirement:** Prevent unintended public access to S3 buckets.
- **Detection:** Public ACL grants, public bucket policy principals, or missing/inadequate S3 public-access-block settings.
- **Positive test:** Private bucket with appropriate public-access-block configuration.
- **Negative test:** Public ACL, public bucket policy, or disabled public-access-block controls.

## 3. Encryption Policies

### AWS-ENC-001 — EBS Encryption Enforcement

- **Severity:** HIGH
- **Category:** ENCRYPTION
- **Target:** AWS EBS volumes
- **Requirement:** Require encryption for EBS volumes.
- **Detection:** EBS volume encryption explicitly disabled or absent where encryption is not guaranteed by the resource configuration.
- **Positive test:** EBS volume with encryption enabled.
- **Negative test:** EBS volume with encryption disabled.

### AWS-ENC-002 — S3 Server-Side Encryption

- **Severity:** HIGH
- **Category:** ENCRYPTION
- **Target:** S3 buckets
- **Requirement:** Require an approved server-side encryption configuration.
- **Detection:** Missing or non-compliant bucket encryption configuration.
- **Positive test:** Bucket configured with approved server-side encryption.
- **Negative test:** Bucket without an approved encryption configuration.

### AWS-ENC-003 — RDS Storage Encryption

- **Severity:** HIGH
- **Category:** ENCRYPTION
- **Target:** AWS RDS instances and clusters.
- **Requirement:** Require storage encryption.
- **Detection:** RDS storage encryption explicitly disabled.
- **Positive test:** RDS resource with storage encryption enabled.
- **Negative test:** RDS resource with storage encryption disabled.

### AWS-ENC-004 — Customer-Managed KMS Enforcement

- **Severity:** HIGH
- **Category:** ENCRYPTION
- **Target:** Designated sensitive AWS resources.
- **Requirement:** Sensitive resources must use customer-managed KMS keys rather than AWS-managed encryption keys.
- **Designation:** `DataClassification=Sensitive` resource tag.
- **Detection:** Sensitive resource using an AWS-managed key or lacking an approved customer-managed key configuration.
- **Positive test:** Sensitive resource configured with a customer-managed KMS key.
- **Negative test:** Sensitive resource using an AWS-managed key or missing its required key configuration.

### AWS-ENC-005 — EFS Encryption Enforcement

- **Severity:** HIGH
- **Category:** ENCRYPTION
- **Target:** Amazon EFS file systems (`aws_efs_file_system`).
- **Requirement:** Require encryption at rest for Terraform-managed EFS file systems.
- **Detection:** Explicitly disabled encryption or an encryption value that cannot be determined at plan time.
- **Positive test:** EFS file system with `encrypted = true`.
- **Negative test:** EFS file system with `encrypted = false` or an unknown encryption value.
- **Unknown-value handling:** Fail closed when Terraform cannot establish the planned encryption value. Unknown KMS key values are outside this policy's scope.
- **Remediation:** Set `encrypted = true` in the `aws_efs_file_system` resource and regenerate the Terraform plan.

## 4. Governance Policies

### AWS-GOV-001 — Mandatory Resource Tags

- **Severity:** MEDIUM
- **Category:** GOVERNANCE
- **Target:** Supported AWS resources.
- **Requirement:** Require `Environment`, `Owner`, and `Project` tags.
- **Positive test:** All mandatory tags are present.
- **Negative test:** One or more mandatory tags are missing.

### AWS-GOV-002 — Resource Naming Convention

- **Severity:** LOW
- **Category:** GOVERNANCE
- **Target:** Supported AWS resources with naming attributes.
- **Requirement:** Enforce lowercase kebab-case naming.
- **Format:** Alphanumeric characters at the beginning and end, with lowercase letters, numbers, and hyphens internally.
- **Positive test:** `payments-prod-api`.
- **Negative test:** `Payments_Prod_API`.
- **Note:** Resource-specific AWS naming length and character restrictions must also be respected.

### AWS-GOV-003 — Approved Environment Values

- **Severity:** MEDIUM
- **Category:** GOVERNANCE
- **Target:** Supported AWS resources.
- **Requirement:** Restrict the `Environment` tag to approved values.
- **Approved values:** `dev`, `staging`, `prod`.
- **Positive test:** `Environment=dev`.
- **Negative test:** `Environment=development` or another unapproved value.

### AWS-GOV-004 — Mandatory Tag Value Validation

- **Severity:** MEDIUM
- **Category:** GOVERNANCE
- **Target:** Supported AWS resources.
- **Requirement:** Mandatory tag values must not be empty or whitespace-only.
- **Required tags:** `Environment`, `Owner`, and `Project`.
- **Positive test:** All mandatory tags contain valid non-empty values.
- **Negative test:** Any mandatory tag contains an empty or whitespace-only value.

## 5. Testing Requirements

Every policy must have:

1. At least one compliant scenario.
2. At least one non-compliant scenario.
3. A stable policy ID assertion.
4. A severity assertion.
5. A category assertion.
6. A resource identification assertion.
7. A remediation assertion.

Testing will use two complementary layers:

- OPA unit tests for policy logic.
- Conftest integration tests against representative Terraform plan JSON fixtures.

## 6. Implementation Principles

- Policies must evaluate Terraform plan JSON rather than raw HCL.
- Only applicable resource changes should be evaluated.
- Resource deletions must not be treated as new security violations.
- Missing or unknown Terraform values must be handled deliberately.
- Policies must avoid false positives caused by unrelated resource attributes.
- Violation output must conform to `docs/POLICY_CONTRACT.md`.
- Policy IDs must never be reused.
- All policy violations initially fail evaluation.

## 7. Scope Notes

The initial implementation targets AWS Terraform resources.

Resource coverage will be explicitly documented. Unsupported resource types must not silently be treated as compliant.

Where Terraform plan JSON does not provide sufficient information to determine compliance, the policy implementation must document the limitation and adopt a deliberate fail-safe or exception strategy.

