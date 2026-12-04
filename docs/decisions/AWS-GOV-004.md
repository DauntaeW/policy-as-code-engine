# AWS-GOV-004 — Mandatory Tag Value Validation

**Policy ID:** AWS-GOV-004  
**Severity:** MEDIUM  
**Category:** GOVERNANCE  
**Status:** Implemented and validated  
**Provider:** HashiCorp AWS 6.73.0  
**Terraform:** 1.15.8  
**Policy Engine:** Open Policy Agent (OPA) / Conftest

## 1. Policy Objective

AWS-GOV-004 requires the values of mandatory organizational tags to be non-empty and non-whitespace.

The policy validates these exact, case-sensitive tag keys:

- `Environment`
- `Owner`
- `Project`

It evaluates explicit Terraform resource tags in plan JSON.

The policy validates values only. Missing required tag keys are handled by AWS-GOV-001, and unapproved Environment values are handled by AWS-GOV-003.

## 2. Terraform Schema Discovery

Schema discovery was performed using AWS provider 6.73.0 through the GitHub Actions hosted runner.

The approved resource scope is:

| Terraform resource | Tag representation |
|---|---|
| `aws_ebs_volume` | `tags` |
| `aws_instance` | `tags` |
| `aws_launch_template` | `tags` |
| `aws_s3_bucket` | `tags` |
| `aws_db_instance` | `tags` |
| `aws_rds_cluster` | `tags` |
| `aws_security_group` | `tags` |

The policy evaluates `change.after.tags`.

`tags_all` is excluded because it can contain provider-level default tags and may be unknown during planning.

## 3. Detection Logic

The policy evaluates only the three mandatory tag keys.

A value is invalid when it is:

- `null` or another non-string value.
- An empty string.
- A string containing only whitespace.

Whitespace validation uses trimming for spaces, tabs, newlines, and carriage returns.

| Condition | Policy result |
|---|---|
| Mandatory tag contains a non-empty string | Compliant |
| Mandatory tag contains an empty string | Confirmed violation |
| Mandatory tag contains whitespace only | Confirmed violation |
| Mandatory tag has a known null or invalid value | Confirmed violation |
| Mandatory tag value is unknown | Indeterminate finding |
| Entire tag map is unknown | Indeterminate finding for each mandatory tag |
| Mandatory tag key is absent | Handled by GOV-001 |

A missing tag is not reported again as an empty-value finding.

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

The policy evaluates the planned tag values rather than previous values.

An unchanged existing resource absent from `resource_changes` is not evaluated.

## 5. IPv4/IPv6 Enforcement

Not applicable.

AWS-GOV-004 evaluates organizational metadata values rather than network addressing.

## 6. Unknown-Value Handling

The policy inspects Terraform's `change.after_unknown` representation.

- A known non-empty string passes value validation.
- A known empty or whitespace-only string produces a confirmed violation.
- A known null or invalid non-string value produces a confirmed violation.
- An unknown mandatory tag value produces an indeterminate finding.
- An entirely unknown tag map produces an indeterminate finding for each mandatory tag.
- A missing mandatory key is owned by GOV-001.

Unknown values unrelated to mandatory tag validation do not independently produce findings.

Both confirmed and indeterminate findings block CI.

## 7. Violation Contract

The canonical violation object contains exactly seven fields:

| Field | Value |
|---|---|
| `policy_id` | `AWS-GOV-004` |
| `title` | Mandatory Tag Value Validation |
| `severity` | MEDIUM |
| `category` | GOVERNANCE |
| `resource` | Terraform resource address |
| `message` | Identifies the empty, invalid, or indeterminate tag value |
| `remediation` | Provide a known, non-empty value for the mandatory tag |

The Conftest adapter adds `msg` for compatibility without changing the canonical seven-field object.

All findings block CI regardless of severity.

## 8. Conftest Integration

Policy file:

`policies/governance/aws_gov_004.rego`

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

`policies/governance/tests/aws_gov_004_test.rego`

The governance suite covers:

- Non-empty mandatory tag values.
- Empty strings.
- Whitespace-only values.
- Null and invalid non-string values.
- Unknown mandatory tag values.
- Entirely unknown tag maps.
- Missing tag ownership with GOV-001.
- Irrelevant unknown attributes.
- Create, update, replacement, delete-only, and no-op behavior.
- Canonical seven-field contract.
- Conftest adapter compatibility.

The combined governance suite passed **58/58 tests**.

### Positive Terraform integration

The positive fixture is:

`examples/phase-2-schema-lab/`

The integration test verified empty `Owner` and whitespace-only `Project` values across eleven governance plan probes.

**Result:** 22 expected GOV-004 findings, with the expected resource addresses verified.

### Negative Terraform integration

The compliant fixture is:

`examples/phase-2-schema-lab-negative/`

All seven dedicated governance probes contain non-empty values for all three mandatory tags.

**Result:** 0 GOV-004 findings, 0 aggregate governance findings, and 0 evaluation exceptions.

## 10. Enforcement Decisions

1. Only explicit resource-level `tags` are evaluated.
2. `tags_all` is excluded.
3. Only `Environment`, `Owner`, and `Project` are validated.
4. Empty and whitespace-only values are confirmed violations.
5. Known null or invalid values are confirmed violations.
6. Unknown mandatory values produce indeterminate findings.
7. Missing keys belong to GOV-001.
8. Environment allowlist enforcement belongs to GOV-003.
9. All findings block CI.

## 11. Scope and Limitations

AWS-GOV-004 evaluates only the seven approved resource types.

It does not:

- Validate arbitrary optional tags.
- Evaluate nested device-specific tags outside the approved root-level tag scope.
- Validate Environment allowlist membership.
- Treat missing keys as empty-value findings.
- Evaluate unchanged resources absent from `resource_changes`.
- Query AWS to discover resources outside the Terraform plan.

The policy validates whether mandatory values are present and meaningful as strings. It does not establish whether an Owner or Project value corresponds to an independently verified organizational identity or project registry.

The policy does not deploy infrastructure or execute `terraform apply`.

## 12. Final Validation and Completion

**Unit test workflow:** #77  
**Positive integration workflow:** #78  
**Negative integration workflow:** #79

| Validation | Result |
|---|---:|
| Combined governance unit tests | 58/58 passed |
| Positive GOV-004 integration | 22 findings detected |
| Negative GOV-004 integration | 0 findings |
| Negative aggregate governance findings | 0 |
| Evaluation exceptions | 0 |
| Latest GitHub Actions workflow | 30/30 steps succeeded |

**Positive integration:** [Run #78](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/47140362672)  
**Negative integration:** [Run #79](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/47152004108)

**Final status:** AWS-GOV-004 completed all 11 policy development steps and passed unit, positive integration, and negative integration validation.