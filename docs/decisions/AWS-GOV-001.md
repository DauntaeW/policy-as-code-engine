# AWS-GOV-001 — Mandatory Resource Tags

**Policy ID:** AWS-GOV-001  
**Severity:** MEDIUM  
**Category:** GOVERNANCE  
**Status:** Implemented and validated  
**Provider:** HashiCorp AWS 6.73.0  
**Terraform:** 1.15.8  
**Policy Engine:** Open Policy Agent (OPA) / Conftest

## 1. Policy Objective

AWS-GOV-001 requires supported Terraform-managed AWS resources to include three mandatory organizational tags:

- `Environment`
- `Owner`
- `Project`

The policy evaluates explicit Terraform resource tags in plan JSON. It produces a finding for each required tag that is confirmed missing or whose presence cannot be determined.

The policy is responsible for tag presence only. Empty or whitespace-only values are handled by AWS-GOV-004, and unapproved Environment values are handled by AWS-GOV-003.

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

The policy evaluates the explicit `change.after.tags` map.

`tags_all` is excluded because it can contain provider-level default tags and may be unknown during planning. The policy therefore requires the resource configuration itself to declare the mandatory tags.

Nested device tags and other resource-specific tag representations are outside this governance policy's approved scope.

## 3. Detection Logic

The policy checks for the exact, case-sensitive keys:

- `Environment`
- `Owner`
- `Project`

Each missing required key produces one independent finding.

| Condition | Policy result |
|---|---|
| Required key exists in explicit tags | No GOV-001 finding |
| Required key is known to be absent | Confirmed violation |
| Entire tag map is unknown | Indeterminate finding for each required key |
| Specific required key presence is unknown | Indeterminate finding for that key |
| Required key exists with an empty value | Handled by GOV-004 |
| Environment has an unapproved value | Handled by GOV-003 |

The policy does not validate tag values or naming conventions.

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

The policy evaluates the planned configuration rather than comparing `change.before` and `change.after`.

An unchanged existing resource that is absent from `resource_changes` is not evaluated.

## 5. IPv4/IPv6 Enforcement

Not applicable.

AWS-GOV-001 evaluates organizational resource metadata rather than network addressing.

## 6. Unknown-Value Handling

The policy uses Terraform's `change.after_unknown` representation.

Unknown values are handled according to whether they prevent the policy from establishing required tag presence.

- A known tag map with a missing required key produces a confirmed violation.
- An entirely unknown tag map produces an indeterminate finding for each mandatory tag.
- A specific required tag whose presence is unknown produces an indeterminate finding for that key.
- Unknown values unrelated to required tag presence do not independently produce findings.

Both confirmed and indeterminate findings block CI.

## 7. Violation Contract

The canonical violation object contains exactly seven fields:

| Field | Value |
|---|---|
| `policy_id` | `AWS-GOV-001` |
| `title` | Mandatory Resource Tags |
| `severity` | MEDIUM |
| `category` | GOVERNANCE |
| `resource` | Terraform resource address |
| `message` | Identifies the missing or indeterminate required tag |
| `remediation` | Add the required tag or make its presence determinable |

The Conftest adapter adds `msg` for compatibility without changing the canonical seven-field object.

All findings block CI regardless of severity.

## 8. Conftest Integration

Policy file:

`policies/governance/aws_gov_001.rego`

Shared governance functionality:

`policies/governance/governance_common.rego`

The policy is evaluated through the governance policy directory:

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

`policies/governance/tests/aws_gov_001_test.rego`

The governance test suite verifies:

- Required tag presence.
- Individual missing tag detection.
- Multiple missing tags.
- Case-sensitive tag keys.
- Entirely unknown tag maps.
- Individually unknown tag presence.
- Known tag values that are empty or unknown, with value validation delegated to GOV-004.
- Create, update, replacement, delete-only, and no-op behavior.
- Canonical seven-field violation contract.
- Conftest adapter compatibility.

The combined governance suite passed **58/58 tests**.

### Positive Terraform integration

The positive fixture is:

`examples/phase-2-schema-lab/`

The integration test verified one missing `Project` tag for each of the seven supported resource types.

**Result:** 7 expected GOV-001 findings, with all seven resource addresses verified.

### Negative Terraform integration

The compliant fixture is:

`examples/phase-2-schema-lab-negative/`

The negative integration verified all seven supported resource types with compliant required tags.

**Result:** 0 GOV-001 findings, 0 aggregate governance findings, and 0 evaluation exceptions.

## 10. Enforcement Decisions

1. Only explicit resource-level `tags` are evaluated.
2. `tags_all` is excluded.
3. Tag keys are case-sensitive.
4. One finding is generated for each missing required key.
5. GOV-001 owns tag presence, not tag value validation.
6. GOV-004 owns empty and whitespace-only mandatory values.
7. GOV-003 owns Environment value restrictions.
8. Unknown required tag presence fails closed through an indeterminate finding.
9. All findings block CI.

## 11. Scope and Limitations

AWS-GOV-001 evaluates only the seven approved resource types.

It does not:

- Evaluate every AWS resource supported by the provider.
- Inspect provider-level `tags_all` as a substitute for explicit tags.
- Validate whether tag values are meaningful.
- Validate Environment values.
- Evaluate unchanged resources absent from the Terraform plan's `resource_changes`.
- Query AWS to discover resources outside the Terraform plan.

A separate full-state governance scan would be required to assess unchanged resources not represented in the plan.

The policy does not deploy infrastructure or execute `terraform apply`.

## 12. Final Validation and Completion

**Unit test workflow:** #77  
**Positive integration workflow:** #78  
**Negative integration workflow:** #79

| Validation | Result |
|---|---:|
| Combined governance unit tests | 58/58 passed |
| Positive GOV-001 integration | 7 findings detected |
| Negative GOV-001 integration | 0 findings |
| Negative aggregate governance findings | 0 |
| Evaluation exceptions | 0 |
| Latest GitHub Actions workflow | 30/30 steps succeeded |

**Positive integration:** [Run #78](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/47140362672)  
**Negative integration:** [Run #79](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/47152004108)

**Final status:** AWS-GOV-001 completed all 11 policy development steps and passed unit, positive integration, and negative integration validation.