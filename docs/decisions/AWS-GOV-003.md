# AWS-GOV-003 — Approved Environment Values

**Policy ID:** AWS-GOV-003  
**Severity:** MEDIUM  
**Category:** GOVERNANCE  
**Status:** Implemented and validated  
**Provider:** HashiCorp AWS 6.73.0  
**Terraform:** 1.15.8  
**Policy Engine:** Open Policy Agent (OPA) / Conftest

## 1. Policy Objective

AWS-GOV-003 restricts the `Environment` tag on supported Terraform-managed AWS resources to three approved values:

- `dev`
- `staging`
- `prod`

The policy evaluates explicit resource tags in Terraform plan JSON.

Environment values are compared exactly and case-sensitively. Values such as `DEV`, `development`, and `Production` are not accepted.

The policy is responsible for Environment value enforcement. Missing required tags are handled by AWS-GOV-001, and empty or whitespace-only mandatory tag values are handled by AWS-GOV-004.

## 2. Terraform Schema Discovery

Schema discovery was performed using AWS provider 6.73.0 through the GitHub Actions hosted runner.

The approved resource scope is:

| Terraform resource | Classification attribute |
|---|---|
| `aws_ebs_volume` | `tags` |
| `aws_instance` | `tags` |
| `aws_launch_template` | `tags` |
| `aws_s3_bucket` | `tags` |
| `aws_db_instance` | `tags` |
| `aws_rds_cluster` | `tags` |
| `aws_security_group` | `tags` |

The policy evaluates the explicit `change.after.tags.Environment` value.

`tags_all` is excluded because it can contain provider-level default tags and may be unknown during planning.

## 3. Detection Logic

The approved values are maintained in the policy:

```rego
gov003_approved_environments := {
    "dev",
    "staging",
    "prod",
}
```

The policy evaluates a known, non-empty Environment value against this exact set.

| Condition | Policy result |
|---|---|
| Value is exactly `dev` | Compliant |
| Value is exactly `staging` | Compliant |
| Value is exactly `prod` | Compliant |
| Known non-empty value is not approved | Confirmed violation |
| Entire tag map is unknown | Indeterminate finding |
| Environment value is unknown | Indeterminate finding |
| Environment key is missing | Handled by GOV-001 |
| Environment value is empty or whitespace-only | Handled by GOV-004 |

The policy does not normalize case or silently translate environment names.

## 4. Change Evaluation

The policy evaluates `change.after` for actionable resource changes.

| Terraform action | Evaluation |
|---|---|
| `["create"]` | Evaluate |
| `["update"]` | Evaluate |
| `["delete", "create"]` | Evaluate replacement |
| `["create", "delete"]` | Evaluate replacement |
| `["delete"]` | Ignore |
| `["no-op"]` | Ignore |
| `["read"]` | Ignore |

The policy evaluates the planned Environment value rather than the previous value.

An unchanged existing resource absent from `resource_changes` is not evaluated.

## 5. IPv4/IPv6 Enforcement

Not applicable.

AWS-GOV-003 evaluates organizational environment metadata rather than network addressing.

## 6. Unknown-Value Handling

The policy inspects Terraform's `change.after_unknown` representation.

- A known, non-empty approved Environment value passes.
- A known, non-empty unapproved value produces a confirmed violation.
- An entirely unknown tag map produces an indeterminate finding.
- An unknown Environment value produces an indeterminate finding.
- Missing and blank values are left to GOV-001 and GOV-004 respectively.

Unknown unrelated tag values do not independently produce Environment findings.

Confirmed unapproved values remain reportable even if unrelated planned attributes are unknown.

Both confirmed and indeterminate findings block CI.

## 7. Violation Contract

The canonical violation object contains exactly seven fields:

| Field | Value |
|---|---|
| `policy_id` | `AWS-GOV-003` |
| `title` | Approved Environment Values |
| `severity` | MEDIUM |
| `category` | GOVERNANCE |
| `resource` | Terraform resource address |
| `message` | Identifies the unapproved or indeterminate Environment value |
| `remediation` | Set Environment to exactly `dev`, `staging`, or `prod` |

The Conftest adapter adds `msg` for compatibility without changing the canonical seven-field object.

All findings block CI regardless of severity.

## 8. Conftest Integration

Policy file:

`policies/governance/aws_gov_003.rego`

Shared governance functionality:

`policies/governance/governance_common.rego`

The policy is evaluated through:

```bash
conftest test tfplan.json \
  --policy policies/governance
```

Unit verification:

```bash
conftest verify \
  --policy policies/governance
```

The workflow uses Conftest 0.71.1.

## 9. Testing Strategy

### Unit testing

Test file:

`policies/governance/tests/aws_gov_003_test.rego`

The governance suite covers:

- All three approved values.
- Unapproved values.
- Case-sensitive comparisons.
- Missing Environment tag ownership with GOV-001.
- Empty and whitespace-only value ownership with GOV-004.
- Entirely unknown tag maps.
- Unknown Environment values.
- Irrelevant unknown attributes.
- Create, update, replacement, delete-only, and no-op behavior.
- Canonical seven-field contract.
- Conftest adapter compatibility.

The combined governance suite passed **58/58 tests**.

### Positive Terraform integration

The positive fixture is:

`examples/phase-2-schema-lab/`

The integration test verified one unapproved `Environment=DEV` value for each of the eleven governance plan probes.

**Result:** 11 expected GOV-003 findings, with the expected resource addresses verified.

### Negative Terraform integration

The compliant fixture is:

`examples/phase-2-schema-lab-negative/`

All seven dedicated governance probes use `Environment=dev`.

**Result:** 0 GOV-003 findings, 0 aggregate governance findings, and 0 evaluation exceptions.

## 10. Enforcement Decisions

1. Only explicit resource-level `tags` are evaluated.
2. `tags_all` is excluded.
3. Approved values are exactly `dev`, `staging`, and `prod`.
4. Comparisons are case-sensitive.
5. Missing Environment keys belong to GOV-001.
6. Empty and whitespace-only Environment values belong to GOV-004.
7. Unknown Environment values fail closed through indeterminate findings.
8. All findings block CI.

## 11. Scope and Limitations

AWS-GOV-003 evaluates only the seven approved resource types.

It does not:

- Normalize Environment values.
- Accept additional environment aliases.
- Validate Environment values for unsupported resource types.
- Inspect provider-level default tags as a substitute for explicit tags.
- Evaluate unchanged resources absent from `resource_changes`.
- Query AWS to discover resources outside the Terraform plan.

The approved environment set is an organizational governance decision. Changes to that set require an intentional policy update and corresponding test changes.

The policy does not deploy infrastructure or execute `terraform apply`.

## 12. Final Validation and Completion

**Unit test workflow:** #77  
**Positive integration workflow:** #78  
**Negative integration workflow:** #79

| Validation | Result |
|---|---:|
| Combined governance unit tests | 58/58 passed |
| Positive GOV-003 integration | 11 findings detected |
| Negative GOV-003 integration | 0 findings |
| Negative aggregate governance findings | 0 |
| Evaluation exceptions | 0 |
| Latest GitHub Actions workflow | 30/30 steps succeeded |

**Positive integration:** [Run #78](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/47140362672)  
**Negative integration:** [Run #79](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/47152004108)

**Final status:** AWS-GOV-003 completed all 11 policy development steps and passed unit, positive integration, and negative integration validation.