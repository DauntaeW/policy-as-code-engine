# Policy Versioning and Release Management

## 1. Purpose

This document defines how the AWS Policy-as-Code Engine is versioned, released, and consumed by independent Terraform repositories.

The objective is to provide controlled policy distribution, reproducible evaluation, and deliberate policy upgrades.

The policy engine must be independently versioned from consuming infrastructure repositories.

## 2. Versioning Model

The engine follows Semantic Versioning:

`MAJOR.MINOR.PATCH`

Example:

`v1.2.3`

| Component | Meaning |
|---|---|
| MAJOR | Incompatible policy interface or contract changes |
| MINOR | New policies, capabilities, or backward-compatible functionality |
| PATCH | Backward-compatible corrections and maintenance changes |

### 2.1 Major releases

Increment the major version when a change introduces an incompatible consumer-facing change.

Examples:

- Changing or removing required violation fields.
- Changing the meaning or type of existing violation fields.
- Removing or renaming a supported policy.
- Introducing incompatible policy input requirements.
- Changing the consumer integration interface in a way that requires migration.

Major releases require migration notes and explicit consumer validation.

### 2.2 Minor releases

Increment the minor version when functionality is added without changing the existing integration contract.

Examples:

- Introducing a new policy identifier.
- Adding a new policy category.
- Adding supported resource types.
- Adding optional policy configuration.
- Expanding policy coverage through an additive capability.

A new policy can cause Terraform plans that previously passed to fail after the consumer upgrades. This is an intentional enforcement change, not a guarantee of unchanged evaluation results.

Release notes must identify new controls, their scope, severity, and potential enforcement impact.

### 2.3 Patch releases

Increment the patch version for backward-compatible maintenance and corrections.

Examples:

- Correcting a Rego implementation defect.
- Fixing an incorrect resource address in a violation.
- Correcting remediation text.
- Improving test coverage without changing policy behavior.
- Documentation corrections.

A security-related bug fix can change evaluation outcomes by detecting violations that were previously missed. Such fixes must explicitly disclose that impact.

## 3. Policy Identifier Stability

Policy identifiers are permanent.

The established format is:

`AWS-{CATEGORY}-{NUMBER}`

Examples:

- `AWS-NET-001`
- `AWS-ENC-001`
- `AWS-GOV-001`

Rules:

1. Never reuse an existing policy identifier.
2. Do not change an identifier merely because the policy title changes.
3. Do not silently remove a published policy.
4. Document deprecated policies and their replacements.
5. Maintain policy metadata consistently across the Rego implementation, catalog, tests, and decision record.

A policy identifier is part of the consumer-facing interface and must remain stable across compatible releases.

## 4. Violation Contract Versioning

The canonical violation contract is maintained in:

`docs/POLICY_CONTRACT.md`

Current contract version:

`1.0`

The seven canonical fields are:

- `policy_id`
- `title`
- `severity`
- `category`
- `resource`
- `message`
- `remediation`

The Conftest adapter may add `msg` for tool compatibility. It must not alter the canonical violation object.

Contract changes must follow these rules:

| Change | Version impact |
|---|---|
| Add a new optional capability without changing the seven fields | MINOR |
| Correct documentation without changing behavior | PATCH |
| Change a required field or its meaning | MAJOR |
| Remove or rename a required field | MAJOR |
| Change a field type or accepted category/severity values incompatibly | MAJOR |

The contract version and engine release version are related but distinct. A release does not automatically require a contract version change.

Any contract change must be documented and tested against the consumer integration before release.

## 5. Git Tags and GitHub Releases

Each approved engine release must have:

1. A semantic version.
2. A Git tag.
3. A GitHub Release.
4. Release notes.
5. A corresponding source commit.
6. Successful policy validation in GitHub Actions.

Use version tags in this format:

- `v1.0.0`
- `v1.1.0`
- `v1.1.1`

Release tags must identify the exact source revision associated with the release.

### 5.1 Release integrity

Release tags must not be moved or reused after publication.

Where available, configure GitHub repository rulesets or tag protection to prevent unauthorized tag updates and deletion.

Release creation should be restricted to authorized maintainers.

Consumers should resolve a release tag to its commit SHA and pin that SHA rather than relying on a mutable branch or tag reference alone.

## 6. Release Requirements

A release must not be published until the following checks pass:

- [ ] Rego formatting is valid.
- [ ] Policy compilation succeeds.
- [ ] All policy unit tests pass.
- [ ] Conftest verification succeeds.
- [ ] Positive integration tests detect expected violations.
- [ ] Negative integration tests accept compliant infrastructure.
- [ ] No unexpected policy evaluation exceptions occur.
- [ ] The seven-field violation contract is preserved.
- [ ] Policy catalog and decision records are current.
- [ ] Release notes describe policy behavior changes.
- [ ] GitHub Actions validation succeeds.

The release must be created from a reviewed and validated commit.

## 7. Dependency Version Management

The engine depends on controlled versions of:

- Terraform.
- AWS Terraform provider.
- Conftest.
- OPA/Rego language compatibility.
- GitHub Actions dependencies.

The current validated CI baseline is:

| Dependency | Validated version |
|---|---|
| Terraform | `1.15.8` |
| AWS provider | `6.73.0` |
| Conftest | `0.71.1` |
| Embedded OPA reported by Conftest | `1.21.1` |

Conftest bundles OPA. The OPA version reported by the installed Conftest binary must therefore be considered when evaluating Rego compatibility.

Do not assume that installing a separate OPA CLI locally guarantees identical behavior to the OPA version embedded in Conftest.

Dependency updates must be deliberate and tested.

Requirements:

1. Pin the versions used in authoritative CI.
2. Commit the Terraform provider lock file for Terraform fixtures.
3. Review dependency release notes before upgrades.
4. Validate Rego syntax and policy behavior after OPA or Conftest upgrades.
5. Regenerate or update provider schema evidence when changing AWS provider versions.
6. Run the complete policy test and integration workflow after dependency changes.
7. Document dependency changes in the relevant release notes.

GitHub Actions dependencies should use controlled versions or immutable commit references where practical.

## 8. Consumer Repository Pinning

The independent consumer repository must not consume unreviewed policy changes.

It must reference a specific engine release and immutable commit SHA.

The preferred approach is to check out the engine repository at the approved commit into a dedicated directory.

Example GitHub Actions checkout:

```yaml
- name: Checkout policy engine
  uses: actions/checkout@v7
  with:
    repository: DauntaeW/policy-as-code-engine
    ref: <ENGINE_COMMIT_SHA>
    path: policy-engine
    persist-credentials: false
```

Replace the placeholder with the actual commit SHA associated with the approved release.

The consumer workflow then references the checked-out policy directory and required data.

Example:

```bash
conftest test plan.json \
  --policy policy-engine/policies/encryption \
  --data policy-engine/policies/encryption/data
```

Network and governance policies must also be evaluated using their corresponding policy directories.

The consumer must not:

- Check out the engine's `main` branch for production policy evaluation.
- Use an unpinned dependency.
- Silently follow the latest release.
- Copy policy source files into the consumer repository.
- Modify engine policies locally without maintaining a separate, explicitly reviewed fork.

The engine remains the source of truth for policy logic.

## 9. Consumer Upgrade Procedure

Policy upgrades must be deliberate.

Recommended procedure:

1. Review the new engine release notes.
2. Identify added, modified, deprecated, or removed policies.
3. Review changes to the violation contract and policy data.
4. Resolve the new release tag to its commit SHA.
5. Update the consumer's pinned commit SHA.
6. Run Terraform plan generation.
7. Evaluate the plan against the upgraded engine.
8. Review new findings and remediation requirements.
9. Run the consumer's compliant and non-compliant integration tests.
10. Merge the upgrade only after validation succeeds.

The consumer's Terraform configuration should not be changed merely to hide an unexpected policy result.

Unexpected findings must be investigated to determine whether they represent:

- An intended new security requirement.
- A policy implementation correction.
- A regression.
- An incorrect consumer configuration.
- A plan representation or unknown-value issue.

## 10. Rollback Procedure

If a policy release causes an unexpected regression:

1. Identify the last known-good engine release.
2. Review the failing policy and release notes.
3. Restore the consumer's previous pinned commit SHA.
4. Rerun consumer policy evaluation.
5. Confirm the previous result is restored.
6. Record the rollback reason.
7. Correct the engine issue through a new reviewed release.

Do not modify or move an already published Git tag to perform a rollback.

A rollback must update the consumer's dependency reference to a previously published immutable revision.

## 11. Policy Evolution Demonstration

The project includes a policy evolution exercise to demonstrate independent policy distribution.

The demonstration must:

1. Establish a consumer Terraform configuration that passes the initial engine release.
2. Introduce a new organizational requirement.
3. Implement the requirement as a new independently tested Rego policy.
4. Complete the required policy development and integration tests.
5. Publish a new engine release.
6. Evaluate the unchanged consumer Terraform configuration against the new release.
7. Confirm that the new policy detects the expected violation.
8. Remediate the Terraform configuration.
9. Upgrade the consumer to the new pinned release.
10. Confirm that the compliant configuration passes.

The demonstration must prove that policy enforcement can evolve independently of infrastructure code.

The original twelve policies remain part of the initial engine baseline. The evolution exercise adds a thirteenth policy to demonstrate this capability.

## 12. Release Governance

The engine repository is the authoritative source for policy definitions and releases.

Release management must preserve:

- Reviewed source changes.
- Reproducible test evidence.
- Immutable release references.
- Stable policy identifiers.
- Explicit contract changes.
- Documented enforcement behavior.
- Controlled consumer upgrades.

A successful GitHub Actions run alone does not constitute a release. The source revision, release metadata, and consumer compatibility must also be verified.

**Final principle:** A consumer must always know exactly which policy revision it is enforcing, why that revision was selected, and what changed when it upgrades.