# Threat Model — AWS Policy-as-Code Engine

## 1. Purpose

This document identifies the security risks, trust assumptions, attack surfaces, and mitigations associated with the AWS Policy-as-Code Engine.

The engine evaluates Terraform plan JSON using Open Policy Agent (OPA), Rego, and Conftest.

Its purpose is to prevent non-compliant infrastructure changes from progressing through CI/CD pipelines.

The threat model covers:

- The policy engine repository.
- Rego policy definitions and external policy data.
- Terraform configuration and plan JSON.
- GitHub Actions workflows.
- Third-party dependencies.
- Policy releases and consumer integration.
- The independent Terraform consumer repository.

## 2. System Scope and Security Objectives

### 2.1 In scope

The system includes:

- Policy source code and unit tests.
- Terraform schema-lab fixtures.
- Terraform plan generation.
- Conftest policy evaluation.
- Approved KMS key allowlist data.
- GitHub Actions workflows.
- Git tags and policy releases.
- Consumer repository dependency references.
- Policy violation reporting.

### 2.2 Out of scope

The initial implementation does not provide:

- Live AWS infrastructure deployment.
- AWS multi-account security enforcement.
- Runtime workload protection.
- Centralized enterprise OPA management.
- A production policy distribution service.
- Automated remediation of infrastructure.
- Guaranteed detection of every possible AWS security misconfiguration.

The engine evaluates the Terraform resource representations and attributes explicitly supported by its policies.

### 2.3 Security objectives

The system must preserve:

1. **Policy integrity:** Unauthorized changes must not silently alter enforcement behavior.
2. **Evaluation integrity:** Terraform plans must be evaluated against the intended policy revision.
3. **Confidentiality:** Terraform plan data and credentials must not be unnecessarily exposed.
4. **Availability:** Policy validation must remain repeatable and operational.
5. **Traceability:** Policy decisions, releases, and validation evidence must be attributable to source revisions.
6. **Fail-safe enforcement:** Relevant unknown values must not silently be treated as compliant.
7. **Reproducibility:** Consumers must know exactly which policy revision they are executing.

## 3. Assets and Security Boundaries

### 3.1 Assets

| Asset | Security importance |
|---|---|
| Rego policy definitions | Determine infrastructure enforcement behavior |
| Policy unit tests | Detect policy logic regressions |
| Terraform plan JSON | May contain sensitive infrastructure configuration and values |
| KMS allowlist data | Defines which customer-managed KMS key ARNs are organizationally approved |
| Violation contract | Defines the interface consumed by CI and other repositories |
| GitHub Actions workflows | Control policy validation and release evidence |
| Git tags and releases | Identify policy revisions consumed by other repositories |
| GitHub repository permissions | Control who can modify policies and workflows |
| Consumer dependency reference | Determines which policy revision evaluates infrastructure |

### 3.2 Trust boundaries

The system has several distinct trust boundaries:

1. **Contributor to engine repository:** A proposed code change must be reviewed and validated before merging.
2. **Engine repository to GitHub Actions:** Workflow execution must use controlled permissions and dependencies.
3. **Terraform configuration to plan JSON:** The plan is an input to policy evaluation and must not be assumed trustworthy merely because Terraform generated it.
4. **Policy release to consumer repository:** The consumer must deliberately select a validated policy revision.
5. **Policy data to policy evaluation:** External data, including the KMS allowlist, influences enforcement decisions and must be controlled.

A successful Terraform plan does not establish that the planned infrastructure is secure. Policy evaluation is an independent security gate.

## 4. Threat Analysis

### 4.1 Unauthorized Policy Modification

**Threat**

An unauthorized or insufficiently reviewed change modifies a Rego policy, shared helper, or policy data file.

An attacker or accidental contributor could weaken a security control, suppress violations, or alter remediation output.

**Potential impact**

- Non-compliant infrastructure passes policy evaluation.
- Existing security controls become ineffective.
- Consumers receive incorrect compliance results.
- Policy releases contain unauthorized behavior.

**Mitigations**

- Protect the default branch.
- Require reviewed pull requests for policy and workflow changes.
- Run policy unit and integration tests before merging.
- Preserve the canonical violation contract.
- Record policy decisions in version-controlled documentation.
- Restrict repository write and release permissions.
- Require release validation before publishing a new version.

**Residual risk**

An authorized reviewer may approve a flawed policy implementation. Automated tests reduce this risk but cannot prove that every security requirement is correctly modeled.

### 4.2 Malicious or Untrusted Pull Requests

**Threat**

A pull request introduces malicious Terraform, Rego, workflow, or supporting code intended to execute during CI or influence policy evaluation.

Pull requests from forks may originate outside the repository's trusted contributor boundary.

**Potential impact**

- Unauthorized workflow behavior.
- Exposure of repository or runner information.
- Modification of test results.
- Supply-chain compromise.
- Attempts to access credentials or other sensitive data.

**Mitigations**

- Use `pull_request` workflows rather than privileged execution of untrusted pull-request code.
- Do not use `pull_request_target` to execute untrusted code.
- Keep workflow permissions at the minimum required.
- Use read-only repository permissions for validation jobs where possible.
- Do not expose secrets to untrusted pull-request workflows.
- Review workflow changes as security-sensitive code.
- Avoid executing downloaded or generated scripts without validation.

**Residual risk**

A malicious contribution may still exploit vulnerabilities in the runner, Terraform providers, OPA, Conftest, or GitHub Actions dependencies.

### 4.3 Terraform Plan JSON Confidentiality

**Threat**

Terraform plan files and their JSON representations may contain sensitive information, including:

- Passwords and tokens.
- Secret configuration values.
- Infrastructure identifiers.
- Network topology.
- Internal resource names.
- Sensitive outputs.
- Values that are marked sensitive in Terraform but remain present in machine-readable plan data.

A plan does not become safe to publish merely because Terraform does not apply it.

**Potential impact**

Disclosure of credentials, internal architecture, or other sensitive infrastructure information.

**Mitigations**

- Never commit `tfplan`, `tfplan.json`, or other generated plan files.
- Add generated plan files to `.gitignore`.
- Avoid printing full plan JSON in GitHub Actions logs.
- Do not upload consumer plan JSON as a public artifact.
- Restrict artifact access and retention where artifact storage is necessary.
- Use synthetic or placeholder values in public schema-lab fixtures.
- Do not include credentials in Terraform fixtures.
- Sanitize diagnostic output before publishing it.
- Treat all consumer-generated plans as potentially sensitive.

**Current implementation consideration**

The engine's existing Terraform evidence workflow uploads positive and negative plan JSON artifacts with a two-day retention period.

Those artifacts must be treated as potentially sensitive even though the current schema-lab workflow is designed to use placeholder values and avoid live AWS infrastructure.

The independent consumer workflow should not upload raw plan JSON by default. If evidence is required, publish a sanitized policy evaluation summary rather than the complete plan.

**Residual risk**

Terraform or provider-generated plan data may contain sensitive values that are not obvious during code review. Artifact retention and access controls reduce exposure but do not eliminate it.

### 4.4 Compromised or Malicious Dependencies

**Threat**

A Terraform provider, Conftest binary, OPA component, GitHub Action, or downloaded dependency is compromised or introduces unexpected behavior.

**Potential impact**

- Execution of malicious code in the CI runner.
- Tampered policy evaluation results.
- Exposure of workflow data.
- Unexpected changes to Terraform plan representation.
- Reproducibility failures.

**Mitigations**

- Pin Terraform and provider versions.
- Commit Terraform provider lock files.
- Pin Conftest versions.
- Record the embedded OPA version reported by Conftest.
- Review dependency release notes before upgrades.
- Validate policy behavior after dependency changes.
- Use controlled GitHub Actions versions.
- Prefer immutable commit SHA references for third-party actions where practical.
- Review dependency updates before merging.

**Residual risk**

Pinned dependencies can still contain vulnerabilities. Pinning improves reproducibility; it does not guarantee that a dependency is secure.

### 4.5 Policy Release Tampering

**Threat**

A published policy tag is moved, deleted, or replaced, causing consumers to retrieve an unintended revision.

A consumer that tracks `main` or a floating tag may silently receive unreviewed policy changes.

**Potential impact**

- Different policy behavior between pipeline executions.
- Unauthorized policy changes in consuming repositories.
- Loss of reproducibility.
- Incorrect security decisions.

**Mitigations**

- Use semantic versioning.
- Publish GitHub Releases with release notes.
- Protect release tags against unauthorized modification.
- Do not reuse published version tags.
- Pin consumer dependencies to immutable commit SHAs.
- Record the engine version and commit SHA used during evaluation.
- Require deliberate consumer upgrades.
- Maintain a documented rollback procedure.

**Residual risk**

An authorized maintainer or compromised release credential could still publish a malicious release. Repository access controls and review requirements reduce this risk.

### 4.6 Terraform Plan Unknown Values

**Threat**

Terraform cannot determine certain resource attributes during planning. A policy may incorrectly treat an unknown security-relevant value as compliant or fail to detect a potential violation.

**Potential impact**

A configuration that cannot be conclusively evaluated may pass policy enforcement.

**Mitigations**

- Inspect `change.after_unknown`.
- Identify security-relevant unknown attributes for every policy.
- Fail closed when an unknown value prevents a reliable compliance decision.
- Distinguish confirmed violations from indeterminate conditions.
- Avoid treating unrelated unknown attributes as violations.
- Give confirmed findings precedence over indeterminate findings where appropriate.
- Test unknown-value handling through OPA unit tests and Terraform integration tests.

**Residual risk**

Terraform plan JSON cannot establish every final infrastructure property. Some attributes depend on provider behavior, AWS-side state, or values only available after apply.

The engine therefore enforces only the decisions supported by the available plan data and documented resource coverage.

### 4.7 KMS Allowlist Manipulation

**Threat**

An unauthorized or incorrect change adds an unapproved KMS key ARN to the encryption allowlist.

The encryption policies may then accept a key that does not meet the organization's actual security requirements.

**Potential impact**

Sensitive resources may be configured with a key that has not received legitimate organizational approval.

**Mitigations**

- Maintain approved key ARNs outside Rego logic.
- Review changes to `policies/encryption/data/kms_approved_keys.yaml`.
- Restrict write access to the policy repository.
- Include allowlist changes in pull-request review.
- Test approved and unapproved key scenarios.
- Use exact key ARNs rather than aliases.
- Document the allowlist as an organizational trust decision.

**Important assumption**

An ARN appearing in the allowlist does not prove that the corresponding AWS key exists, is customer-managed, or has appropriate key policies and permissions.

The current engine validates the configured ARN against the approved list. It does not independently query AWS to verify the actual key.

**Residual risk**

Compromise of the approval process or incorrect allowlist data can undermine the effectiveness of this control.

### 4.8 Policy Evaluation Exceptions and Fail-Open Behavior

**Threat**

A Rego runtime error, malformed input, missing policy data, or Conftest execution problem prevents a policy from evaluating correctly.

If CI treats an evaluation exception as success, non-compliant infrastructure may progress.

**Potential impact**

Security controls are bypassed without an explicit policy decision.

**Mitigations**

- Validate Rego syntax.
- Run OPA unit tests.
- Run Conftest verification.
- Validate plan JSON and Conftest output.
- Explicitly check evaluation exceptions in integration workflows.
- Require expected exit codes.
- Fail CI when policy evaluation cannot complete reliably.
- Keep positive and negative integration tests independent.
- Test policy data loading explicitly.

**Residual risk**

A defect in the workflow's exception detection or result parsing could still produce an incorrect status. Workflow changes must therefore receive the same review as policy changes.

### 4.9 Insufficient Resource Coverage

**Threat**

A policy evaluates only selected Terraform resource types or representations, while equivalent infrastructure can be configured through unsupported resources or attributes.

**Potential impact**

An unsupported configuration path may bypass the intended control.

**Mitigations**

- Document supported resource types for every policy.
- Inspect provider schemas and actual plan JSON.
- Test alternative resource representations.
- Explicitly document exclusions.
- Avoid claiming that a resource is protected when it is not evaluated.
- Review resource coverage when upgrading the AWS provider.

**Residual risk**

The engine's policies do not represent complete AWS security posture management. Resources and configuration paths outside documented policy coverage may remain unevaluated.

### 4.10 Insufficient GitHub Actions Permissions

**Threat**

A workflow receives permissions beyond those required for policy validation.

A compromised step could misuse write access or other available credentials.

**Potential impact**

- Unauthorized repository modifications.
- Workflow manipulation.
- Unauthorized release activity.
- Exposure of repository information.

**Mitigations**

- Declare explicit workflow permissions.
- Use read-only permissions for validation jobs where possible.
- Do not grant `contents: write` to ordinary policy validation jobs.
- Separate release permissions from validation permissions.
- Avoid storing AWS credentials when live AWS access is unnecessary.
- Review permission changes in pull requests.

**Current implementation**

The existing Terraform evidence workflow declares:

```yaml
permissions:
  contents: read
```

It runs on GitHub-hosted Ubuntu runners and does not execute `terraform apply` or configure live AWS credentials.

This is consistent with the project's no-live-infrastructure constraint.

**Residual risk**

Third-party actions and dependencies execute within the runner's trust boundary. Least-privilege permissions reduce the impact of compromise but do not eliminate runner-level risk.

## 5. Security Assumptions

The current implementation relies on the following assumptions:

1. GitHub account and repository access are protected.
2. Repository contributors follow the review process.
3. The default branch is the authoritative source of approved policy logic.
4. GitHub-hosted runners provide the execution environment for Terraform integration tests.
5. Terraform provider schemas and plan representations are inspected and validated.
6. Consumer repositories pin an approved policy release.
7. Approved KMS key data is maintained through an authorized review process.
8. Terraform plan data is treated as sensitive.
9. The engine does not require live AWS infrastructure to evaluate its supported policies.
10. Policy results are only as reliable as the input plan and supported resource coverage.

These are design assumptions, not guarantees.

## 6. Security Controls Summary

| Security area | Primary control |
|---|---|
| Policy integrity | Branch protection, pull-request review, automated tests |
| Plan confidentiality | No committed plans, restricted artifacts, sanitized output |
| Dependency integrity | Version pinning, lock files, controlled updates |
| Release integrity | Semantic versions, protected tags, immutable commit pins |
| Evaluation integrity | Unit tests, integration tests, exception detection |
| Unknown values | Explicit `after_unknown` handling |
| KMS approval | Reviewed external allowlist |
| CI permissions | Least-privilege GitHub Actions permissions |
| Resource coverage | Documented schema support and limitations |

## 7. Residual Risks and Limitations

The engine is a preventive policy evaluation component, not a complete cloud security platform.

It does not guarantee:

- That every AWS resource type is evaluated.
- That all security-relevant attributes are available during Terraform planning.
- That an approved KMS ARN represents a correctly configured real key.
- That Terraform plans contain no sensitive data.
- That every third-party dependency is free from vulnerabilities.
- That a passing plan remains compliant after deployment or subsequent changes outside Terraform.
- That a policy implementation is logically correct merely because its tests pass.

Additional controls may be required in a production environment, including AWS-side configuration monitoring, centralized logging, IAM governance, secrets management, and runtime security monitoring.

## 8. Future Security Improvements

Potential future improvements include:

1. Immutable SHA pinning for all third-party GitHub Actions.
2. Automated dependency vulnerability scanning.
3. Automated secret scanning.
4. Stronger release tag protection.
5. Sanitized policy evaluation artifacts.
6. Signed release attestations.
7. Policy coverage reporting.
8. AWS-side verification of approved KMS key ownership and configuration.
9. Additional Terraform resource coverage.
10. Centralized policy evaluation reporting across consumer repositories.

These improvements are future extensions and are not represented as capabilities of the current engine.

## 9. Threat Model Review

This threat model must be reviewed when significant changes affect:

- Policy execution architecture.
- Repository permissions.
- CI/CD workflows.
- Dependency management.
- Policy distribution.
- Terraform plan handling.
- External policy data.
- Consumer integration.
- Release governance.

Changes that introduce new trust boundaries or sensitive data flows require an updated threat assessment.

**Final principle:** The policy engine must protect the integrity of its enforcement decisions while treating Terraform plans, policy dependencies, external data, and release references as security-sensitive inputs.