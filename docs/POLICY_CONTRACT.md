# Policy Violation Contract

- **Status:** Accepted
- **Version:** 1.0
- **Date:** 2026-11-19

## 1. Purpose

This document defines the standardized violation format used by all policies in the AWS Policy-as-Code Engine.

The contract provides a consistent interface between Rego policies, Conftest, CI/CD workflows, and consuming infrastructure repositories.

## 2. Violation Schema

Every policy violation must produce a structured JSON object containing these seven required fields:

| Field | Type | Description |
|---|---|---|
| `policy_id` | String | Globally unique policy identifier |
| `title` | String | Short, descriptive policy name |
| `severity` | String | Risk classification |
| `category` | String | Policy domain |
| `resource` | String | Terraform resource address |
| `message` | String | Explanation of the violation |
| `remediation` | String | Actionable corrective guidance |

### Example

```json
{
  "policy_id": "AWS-NET-001",
  "title": "Unrestricted SSH ingress",
  "severity": "HIGH",
  "category": "NETWORK",
  "resource": "aws_security_group.example",
  "message": "SSH ingress is allowed from 0.0.0.0/0.",
  "remediation": "Restrict SSH access to approved trusted CIDR ranges."
}
```

## 3. Policy ID Convention

Policy identifiers follow this format:

`AWS-{CATEGORY}-{NUMBER}`

| Prefix | Category |
|---|---|
| `AWS-NET` | Network security |
| `AWS-ENC` | Encryption |
| `AWS-GOV` | Governance |

Numbers are zero-padded to three digits and allocated sequentially within each category.

Policy identifiers must remain unique and must never be reassigned to a different policy.

## 4. Severity Classification

| Severity | Definition |
|---|---|
| CRITICAL | Severe security exposure or unacceptable risk |
| HIGH | Significant security or governance weakness |
| MEDIUM | Meaningful control deficiency requiring remediation |
| LOW | Minor policy deviation or lower-impact weakness |

Severity describes the potential impact of a violation, not its remediation difficulty.

All violations block policy evaluation initially, regardless of severity.

Future exceptions or warning-only behavior require an explicit architectural decision.

## 5. Policy Categories

The initial engine supports three categories:

- `NETWORK`
- `ENCRYPTION`
- `GOVERNANCE`

Additional categories require an explicit scope and contract update.

## 6. Mandatory Requirements

Every policy violation must:

1. Include all seven required fields.
2. Use a valid and unique policy identifier.
3. Use an approved severity value.
4. Use an approved category.
5. Identify the affected Terraform resource.
6. Explain the reason for non-compliance.
7. Provide actionable remediation guidance.

## 7. Deterministic Output

Given identical Terraform plan input and policy versions, evaluation must produce consistent results.

Policies must avoid timestamps, random identifiers, and other nondeterministic values in violation output.

## 8. Testing Requirements

Every policy must include:

- A compliant test case.
- A non-compliant test case.
- Verification of the policy identifier.
- Verification of severity and category.
- Verification of resource identification.
- Verification that remediation guidance is present.

## 9. Compatibility

The violation schema is a shared interface consumed by:

- Conftest policy evaluation.
- GitHub Actions reporting.
- The future policy-engine-consumer repository.
- The future IaC Vending Machine.

Changes to required fields, field meanings, or severity behavior must be treated as contract changes and documented before implementation.

## 10. Versioning

The initial contract version is `1.0`.

Future incompatible changes require a major contract version increment. Backward-compatible additions may use a minor version increment.

