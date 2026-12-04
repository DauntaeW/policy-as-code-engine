# AWS-GOV-002 — Resource Naming Convention

**Policy ID:** AWS-GOV-002  
**Severity:** LOW  
**Category:** GOVERNANCE  
**Status:** Implemented and validated  
**Provider:** HashiCorp AWS 6.73.0  
**Terraform:** 1.15.8  
**Policy Engine:** Open Policy Agent (OPA) / Conftest

## 1. Policy Objective

AWS-GOV-002 enforces a consistent lowercase kebab-case naming convention for supported Terraform-managed AWS resources.

The policy evaluates explicit resource names, configured naming prefixes, and the `Name` tag for resource types that do not expose a root-level name attribute.

The policy validates the configured name or prefix represented in Terraform plan JSON. It does not claim that a provider-generated final name is known when Terraform only supplies a prefix.

## 2. Terraform Schema Discovery

Schema discovery was performed using AWS provider 6.73.0 through the GitHub Actions hosted runner.

The approved resource scope and naming attributes are:

| Terraform resource | Complete name | Prefix |
|---|---|---|
| `aws_ebs_volume` | `tags.Name` | Not supported by this policy |
| `aws_instance` | `tags.Name` | Not supported by this policy |
| `aws_launch_template` | `name` | `name_prefix` |
| `aws_s3_bucket` | `bucket` | `bucket_prefix` |
| `aws_db_instance` | `identifier` | `identifier_prefix` |
| `aws_rds_cluster` | `cluster_identifier` | `cluster_identifier_prefix` |
| `aws_security_group` | `name` | `name_prefix` |

The policy uses resource-specific schema representations rather than assuming every AWS resource has a root-level `name` attribute.

## 3. Detection Logic

The policy uses two RE2-compatible regular expressions.

Complete names:

```text
^[a-z0-9]+(-[a-z0-9]+)*$
```

Prefixes:

```text
^[a-z0-9]+(-[a-z0-9]+)*-?$
```

### Complete-name requirements

A complete name must:

- Start with a lowercase letter or number.
- Contain only lowercase letters, numbers, and single hyphens.
- Separate segments with single hyphens.
- End with a lowercase letter or number.

### Prefix requirements

A configured prefix follows the same rules, but may end with a hyphen.

| Condition | Policy result |
|---|---|
| Known complete name matches pattern | Compliant |
| Known complete name does not match | Confirmed violation |
| Known prefix matches prefix pattern | Compliant prefix |
| Known prefix does not match | Confirmed violation |
| Name or prefix is known to be missing | Confirmed violation |
| Name or prefix cannot be determined | Indeterminate finding |

For EBS volumes and EC2 instances, the policy evaluates `tags.Name`.

For Launch Templates, S3 buckets, RDS instances, RDS clusters, and security groups, it evaluates the resource-specific name or prefix attributes.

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

The policy evaluates the planned name or prefix rather than the previous resource name.

An unchanged existing resource absent from `resource_changes` is not evaluated.

## 5. IPv4/IPv6 Enforcement

Not applicable.

AWS-GOV-002 evaluates resource naming attributes rather than network addressing.

## 6. Unknown-Value Handling

The policy inspects `change.after_unknown`.

- A known complete name is validated directly.
- A known prefix is validated even when the final generated name is unknown.
- An unknown name with no known prefix produces an indeterminate finding.
- An unknown `Name` tag produces an indeterminate finding.
- A known missing name or prefix produces a confirmed violation.

A valid prefix does not prove that the provider-generated final name will comply with the full naming convention. The policy validates the configured prefix only.

Unknown unrelated attributes do not independently produce findings.

All confirmed and indeterminate findings block CI.

## 7. Violation Contract

The canonical violation object contains exactly seven fields:

| Field | Value |
|---|---|
| `policy_id` | `AWS-GOV-002` |
| `title` | Resource Naming Convention |
| `severity` | LOW |
| `category` | GOVERNANCE |
| `resource` | Terraform resource address |
| `message` | Identifies invalid, missing, or indeterminate naming configuration |
| `remediation` | Configure a compliant lowercase kebab-case name or prefix |

The Conftest adapter adds `msg` for compatibility without changing the canonical seven-field object.

All findings block CI regardless of severity.

## 8. Conftest Integration

Policy file:

`policies/governance/aws_gov_002.rego`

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

`policies/governance/tests/aws_gov_002_test.rego`

The governance suite covers:

- Valid and invalid complete names.
- Valid and invalid prefixes.
- Lowercase and uppercase behavior.
- Single and repeated hyphen behavior.
- Numeric name segments.
- EBS and EC2 `Name` tag handling.
- Resource-specific name and prefix attributes.
- Missing name configuration.
- Unknown names and prefixes.
- Known prefix with unknown generated name.
- Lifecycle behavior.
- Canonical seven-field contract.
- Conftest adapter compatibility.

The combined governance suite passed **58/58 tests**.

### Positive Terraform integration

The positive fixture is:

`examples/phase-2-schema-lab/`

The integration test verified four intentionally invalid naming configurations:

- `aws_ebs_volume.gov_step2_ebs`
- `aws_instance.gov_step2_instance`
- `aws_launch_template.gov_step2_template_name`
- `aws_security_group.gov_step2_sg_name`

**Result:** 4 expected GOV-002 findings, with the expected resource addresses verified.

### Negative Terraform integration

The compliant fixture is:

`examples/phase-2-schema-lab-negative/`

The negative integration verified compliant names and prefixes across all seven supported resource types.

**Result:** 0 GOV-002 findings, 0 aggregate governance findings, and 0 evaluation exceptions.

## 10. Enforcement Decisions

1. Complete names use the approved lowercase kebab-case expression.
2. Prefixes may contain a trailing hyphen.
3. EBS and EC2 use `tags.Name`.
4. Other supported resources use their schema-specific name or prefix attributes.
5. A configured prefix is validated even when the generated final name is unknown.
6. The policy does not claim that a valid prefix proves the final generated name is compliant.
7. AWS-specific naming restrictions remain separate from this organizational convention.
8. Unknown naming configuration fails closed through an indeterminate finding.
9. All findings block CI.

## 11. Scope and Limitations

AWS-GOV-002 evaluates only the seven approved resource types.

It does not:

- Validate every AWS resource naming convention.
- Replace AWS-specific resource naming restrictions.
- Verify the final generated name when only a prefix is configured.
- Inspect names of unchanged resources absent from `resource_changes`.
- Query AWS to discover resources outside the Terraform plan.

The regular expressions represent the project's organizational naming convention, not a complete implementation of every AWS service's naming constraints.

The policy does not deploy infrastructure or execute `terraform apply`.

## 12. Final Validation and Completion

**Unit test workflow:** #77  
**Positive integration workflow:** #78  
**Negative integration workflow:** #79

| Validation | Result |
|---|---:|
| Combined governance unit tests | 58/58 passed |
| Positive GOV-002 integration | 4 findings detected |
| Negative GOV-002 integration | 0 findings |
| Negative aggregate governance findings | 0 |
| Evaluation exceptions | 0 |
| Latest GitHub Actions workflow | 30/30 steps succeeded |

**Positive integration:** [Run #78](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/47140362672)  
**Negative integration:** [Run #79](https://github.com/DauntaeW/policy-as-code-engine/actions/runs/47152004108)

**Final status:** AWS-GOV-002 completed all 11 policy development steps and passed unit, positive integration, and negative integration validation.