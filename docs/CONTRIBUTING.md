# Contributing to the AWS Policy-as-Code Engine

## 1. Purpose

This document defines the engineering requirements for contributing policies, tests, fixtures, and supporting documentation to the AWS Policy-as-Code Engine.

The objective is to ensure every contribution preserves the engine's consistency, reliability, security, and backward compatibility.

All new policies and significant changes to existing policies must follow the project's [Policy Development Standard](POLICY-DEVELOPMENT-STANDARD.md).

## 2. Repository Structure

The repository separates policy logic, unit tests, Terraform integration fixtures, and documentation.

```text
policy-as-code-engine/
├── .github/
│   └── workflows/
│       └── terraform-evidence.yml
├── docs/
│   ├── decisions/
│   │   └── AWS-{POLICY-ID}.md
│   ├── LESSONS_LEARNT.md
│   ├── POLICY-DEVELOPMENT-STANDARD.md
│   ├── POLICY_CATALOG.md
│   ├── POLICY_CONTRACT.md
│   ├── CONTRIBUTING.md
│   ├── POLICY_VERSIONING.md
│   └── THREAT_MODEL.md
├── examples/
│   ├── phase-1-lab/
│   ├── phase-2-schema-lab/
│   └── phase-2-schema-lab-negative/
└── policies/
    ├── network/
    │   ├── aws_net_001.rego
    │   ├── aws_net_002.rego
    │   ├── aws_net_003.rego
    │   ├── aws_net_004.rego
    │   └── tests/
    ├── encryption/
    │   ├── aws_enc_001.rego
    │   ├── aws_enc_002.rego
    │   ├── aws_enc_003.rego
    │   ├── aws_enc_004.rego
    │   ├── data/
    │   └── tests/
    └── governance/
        ├── governance_common.rego
        ├── aws_gov_001.rego
        ├── aws_gov_002.rego
        ├── aws_gov_003.rego
        ├── aws_gov_004.rego
        └── tests/
```

New policies must be placed in their appropriate category directory. Policy-specific tests must be maintained in that category's `tests/` directory.

Shared Terraform fixtures may be extended when necessary, but compliant and non-compliant fixtures must remain independent.

## 3. Before Contributing

Before implementing a new policy:

1. Review the [AWS Policy Catalog](POLICY_CATALOG.md).
2. Confirm the requirement is not already enforced by an existing policy.
3. Identify the appropriate policy category.
4. Confirm the policy has an approved identifier, title, severity, and objective.
5. Review the [Policy Violation Contract](POLICY_CONTRACT.md).
6. Review existing policies in the same category.
7. Identify potential interactions with existing policy logic.

Policy identifiers must be unique and must never be reassigned.

The established identifier format is:

`AWS-{CATEGORY}-{NUMBER}`

Supported categories:

- `NETWORK`
- `ENCRYPTION`
- `GOVERNANCE`

Severity must use one of:

- `CRITICAL`
- `HIGH`
- `MEDIUM`
- `LOW`

All policy violations block CI regardless of severity unless an explicit architectural decision changes this behavior.

## 4. Mandatory Policy Development Process

Every new policy must complete all 11 steps in the [Policy Development Standard](POLICY-DEVELOPMENT-STANDARD.md).

### Step 1 — Discover Provider Schema

Identify the relevant AWS provider resource types and inspect their schemas.

Determine:

- Attribute names and data types.
- Required, optional, and computed attributes.
- Nested block structures.
- Alternative resource representations.
- Provider version.

Do not assume different Terraform resource types expose equivalent attributes in the same format.

### Step 2 — Inspect Actual Terraform Plan JSON

Generate Terraform plans through the GitHub Actions workflow.

Inspect:

- `resource_changes`
- `change.actions`
- `change.after`
- `change.after_unknown`

Validate the actual plan representation rather than relying exclusively on provider documentation or Terraform source configuration.

### Step 3 — Identify Relevant Attributes

Document the attributes that determine compliance.

Identify:

- Confirmed violation conditions.
- Compliant conditions.
- Boundary conditions.
- Alternative representations.
- Attributes that are irrelevant to the policy decision.

Avoid broad checks that create false positives from unrelated resource attributes.

### Step 4 — Define Resource Lifecycle Behavior

Evaluate the planned resource configuration.

The standard lifecycle behavior is:

| Terraform actions | Policy behavior |
|---|---|
| `["create"]` | Evaluate |
| `["update"]` | Evaluate |
| `["delete","create"]` | Evaluate replacement |
| `["create","delete"]` | Evaluate replacement |
| `["delete"]` | Ignore |
| `["no-op"]` | Ignore unless explicitly justified |

Use `change.after` to evaluate the planned configuration.

Any deviation from the standard lifecycle behavior must be documented and tested.

### Step 5 — Define Unknown-Value Handling

Inspect `change.after_unknown`.

Determine whether unknown values can affect the compliance decision.

Requirements:

- Fail closed when an unknown security-relevant value prevents a reliable decision.
- Do not fail on unrelated unknown attributes.
- Distinguish confirmed violations from indeterminate conditions.
- Do not describe an indeterminate condition as a confirmed exposure.
- Preserve confirmed violations when unrelated values are unknown.
- Test relevant unknown-value scenarios.

### Step 6 — Implement the Violation Contract

Every policy must produce the canonical seven-field violation object:

| Field | Requirement |
|---|---|
| `policy_id` | Unique policy identifier |
| `title` | Policy title |
| `severity` | Approved uppercase severity |
| `category` | Approved policy category |
| `resource` | Terraform resource address |
| `message` | Clear explanation of the violation |
| `remediation` | Actionable corrective guidance |

Do not add fields to the canonical violation object.

Conftest's `msg` field must be added through the adapter rather than modifying the canonical object.

### Step 7 — Integrate with Conftest

Implement the policy in its appropriate category directory.

Follow the existing Rego package architecture and shared helper conventions.

The current engine uses `package main` across policy files. Policies contribute to a shared `violations` namespace.

Consequently:

- Use unique helper names.
- Use unique test rule names.
- Do not assume the aggregate `violations` set contains findings from only one policy.
- Filter test assertions by `policy_id`.
- Preserve existing policy behavior.
- Do not change the package architecture merely to isolate a test.

Encryption policies must load the approved KMS data directory where required.

### Step 8 — Write and Run Unit Tests

Create a policy-specific test file:

`policies/{category}/tests/{policy_file}_test.rego`

Tests must cover applicable scenarios, including:

- Confirmed violations.
- Compliant configurations.
- Relevant boundary conditions.
- Alternative resource representations.
- Multiple findings.
- Resource lifecycle behavior.
- Unknown and null values.
- Exact seven-field contract.
- Conftest adapter behavior.

Run the applicable category test suite.

Examples:

**Network**

```powershell
opa fmt -w .\policies\network
opa check .\policies\network
opa test .\policies\network -v
```

**Encryption**

```powershell
opa fmt -w .\policies\encryption
opa check .\policies\encryption
opa test .\policies\encryption -v
```

**Governance**

```powershell
opa fmt -w .\policies\governance
opa check .\policies\governance
opa test .\policies\governance -v
```

Formatting an entire category directory is appropriate only when the resulting diff is reviewed to ensure unrelated files are not unintentionally changed.

### Step 9 — Perform Positive Integration Testing

The positive integration fixture intentionally contains non-compliant infrastructure.

Extend:

`examples/phase-2-schema-lab/`

The GitHub Actions workflow must:

1. Generate a Terraform plan.
2. Convert the plan to JSON.
3. Run Conftest.
4. Verify the expected policy identifier.
5. Verify the exact expected finding count.
6. Verify expected resource addresses where applicable.
7. Confirm there are no evaluation exceptions.
8. Report success only when all expected denials are detected.

An expected policy denial is a successful integration-test outcome. Do not weaken the production policy to make the test pass.

### Step 10 — Perform Negative Integration Testing

The negative integration fixture contains compliant infrastructure.

Extend:

`examples/phase-2-schema-lab-negative/`

The workflow must:

1. Generate a fresh Terraform plan.
2. Evaluate the plan using normal Conftest enforcement.
3. Confirm the policy reports zero findings.
4. Confirm there are no evaluation exceptions.
5. Confirm Conftest exits successfully.

Do not suppress denials or introduce exceptions to force a successful result.

The positive and negative fixtures must remain independent.

### Step 11 — Create a Policy Decision Record

Create:

`docs/decisions/AWS-{POLICY-ID}.md`

Each decision record must contain:

1. Policy Objective
2. Terraform Schema Discovery
3. Detection Logic
4. Change Evaluation
5. IPv4/IPv6 Enforcement, where applicable
6. Unknown-Value Handling
7. Violation Contract
8. Conftest Integration
9. Testing Strategy
10. Enforcement Decisions
11. Scope and Limitations
12. Final Validation and Completion

Include actual unit-test results and GitHub Actions run IDs.

Document the reasoning behind implementation decisions, limitations, and trade-offs.

A policy is not complete until its decision record has been committed and pushed.

## 5. GitHub Actions and Terraform Execution

Terraform integration testing must run on GitHub-hosted runners.

The local development environment is used for:

- Editing Rego and Terraform files.
- Reviewing changes.
- Running available lightweight OPA validation.
- Git operations.
- Reviewing workflow results.

GitHub Actions is the authoritative environment for Terraform integration testing.

Requirements:

- Use the existing `terraform-evidence.yml` workflow unless a separate workflow is technically justified.
- Keep Terraform, AWS provider, OPA, and Conftest versions controlled.
- Use placeholder credentials only where the provider requires them.
- Do not use live AWS data sources or operations that require AWS API calls.
- Do not execute `terraform apply`.
- Do not provision billable AWS resources.
- Preserve normal Conftest enforcement outside deliberate positive-test assertions.

## 6. Encryption Policy Data

The encryption category uses external policy data for approved customer-managed KMS key ARNs.

Current location:

`policies/encryption/data/kms_approved_keys.yaml`

When testing policies that require this data, load the directory explicitly:

```bash
conftest verify \
  --policy policies/encryption \
  --data policies/encryption/data
```

Do not embed organization-approved KMS key lists directly into Rego policy logic.

The allowlist represents an organizational trust decision. Inclusion in the allowlist does not independently prove that a real AWS key exists or that its ownership and configuration are correct.

Changes to approved key data must be reviewed as security-relevant changes.

## 7. Review and Pull Request Requirements

Before submitting a contribution:

- [ ] Policy objective and scope are clear.
- [ ] Policy identifier and metadata are approved.
- [ ] Provider schema has been inspected.
- [ ] Actual Terraform plan representation has been inspected.
- [ ] Lifecycle behavior is defined.
- [ ] Unknown-value behavior is defined.
- [ ] Seven-field violation contract is preserved.
- [ ] Policy-specific unit tests pass.
- [ ] Existing policy tests still pass.
- [ ] Positive integration detects expected violations.
- [ ] Negative integration accepts compliant configuration.
- [ ] No evaluation exceptions occur.
- [ ] Decision record is complete.
- [ ] Documentation and policy catalog are updated where necessary.
- [ ] `git diff --check` passes.
- [ ] Changes are committed and pushed.

Pull requests should explain:

1. What requirement is being enforced.
2. Why the control is necessary.
3. Which Terraform resource types are supported.
4. How unknown values are handled.
5. What tests were added.
6. What existing behavior could be affected.

## 8. Engineering Principles

Contributions must preserve the following principles:

1. **Evidence over assumptions:** Validate actual Terraform plan representations.
2. **Fail closed where justified:** Security-relevant unknown values must not silently bypass enforcement.
3. **Consistent contracts:** Preserve the canonical violation schema.
4. **Test isolation:** Prevent shared-package test contamination.
5. **Independent fixtures:** Maintain separate compliant and non-compliant integration inputs.
6. **No unnecessary infrastructure:** Do not require live AWS deployments for policy validation.
7. **Backward compatibility:** Avoid regressions in existing policies.
8. **Document decisions:** Retain implementation rationale and validation evidence.
9. **Repeatability:** Follow the same 11-step development process for every policy.

A contribution is accepted only when its behavior is supported by repeatable test evidence.