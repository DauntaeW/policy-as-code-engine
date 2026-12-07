# AWS Policy-as-Code Engine

A reusable, version-controlled policy engine for enforcing AWS security and governance standards against Terraform infrastructure plans.

Built with **Open Policy Agent (OPA)**, **Rego**, **Conftest**, and **Terraform**, this project demonstrates automated preventive controls within an Infrastructure as Code delivery pipeline.

## Project Objectives

- Enforce AWS security and governance requirements before infrastructure deployment.
- Detect insecure infrastructure configurations through automated policy evaluation.
- Provide actionable policy violations with remediation guidance.
- Maintain independently versioned and reusable policy releases.
- Integrate policy enforcement into GitHub Actions CI/CD workflows.

## Architecture

Terraform configuration is converted into machine-readable plan JSON. Conftest evaluates the resulting plan against Rego policies using OPA.

A policy violation produces a failed evaluation, allowing CI/CD workflows to prevent non-compliant infrastructure changes from progressing.

## Policy Domains

| Domain | Controls |
|---|---|
| Network Security | Restrict dangerous ingress and prevent public exposure |
| Encryption | Enforce encryption requirements for EBS, S3, RDS, Customer-managed KMS, and EFS |
| Governance | Enforce mandatory tags, naming conventions, approved environments, and mandatory tag value validation |

## Technology Stack

- AWS
- Terraform
- Open Policy Agent (OPA)
- Rego
- Conftest
- GitHub Actions
- Git and GitHub

## Testing Strategy

The project uses two complementary testing layers:

1. OPA unit tests validate individual policy logic.
2. Conftest integration tests evaluate representative Terraform plan JSON fixtures.

Both compliant and non-compliant scenarios are tested.

## Policy Distribution and Versioning

Policies are maintained independently from consuming infrastructure repositories.

Releases use semantic versioning. Consumer repositories explicitly pin policy versions to ensure reproducible and controlled policy adoption.

## Project Scope

The initial implementation focuses on AWS Terraform resources, with an extensible architecture intended to support additional providers and infrastructure formats in the future.

No live AWS deployment is required to run the policy engine or its test suite.

## Repository Structure

See [repository_architecture.md](repository_architecture.md) for the planned repository layout.

## Security Considerations

Terraform plan files may contain sensitive configuration values.

- Plan JSON must not be committed to the repository.
- CI artifacts containing plan data must be access-controlled.
- Secrets and credentials must never be included in fixtures.
- Policy evaluation logs should avoid exposing sensitive values.

## Project Status

The AWS Policy-as-Code Engine currently implements **13 security and governance policies** across three policy domains.

### Policy Test Results

| Domain | Passing tests |
|---|---:|
| Network | 105 |
| Encryption | 107 |
| Governance | 58 |
| **Total** | **270** |

### Implementation Status

- 13 implemented policies.
- Seven-field standardized violation contract.
- Positive and negative Terraform integration testing.
- Automated GitHub Actions validation.
- Independently versioned policy releases.
- Separate Terraform consumer repository.
- Controlled policy evolution through AWS-ENC-005.

The initial stable release is `v1.0.0`. The next release, `v1.1.0`, introduces AWS-ENC-005 — EFS Encryption Enforcement.

No live AWS infrastructure is deployed during policy validation.

## License

See [LICENSE](LICENSE).
