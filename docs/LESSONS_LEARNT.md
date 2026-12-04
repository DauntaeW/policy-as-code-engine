### Every engineering issue and edge case resolved while building the Policy-as-Code engine


1. Rego Language & Compiler Semantics

- Reserved Keywords as Variables: Using default as a local variable name caused parse failures because default is a reserved keyword in Rego; renamed to default_block.
- Unsafe Variable Binding in Loops: Using some i with i < count(arr) without directly indexing arr[i] in the same rule body leaves i unbound; switched to some i, _ in arr to bind indices safely.
- Negation & Grouping Syntax: Multi-line conditions inside not (...) and infix or expressions caused parse errors; extracted multi-condition checks into dedicated boolean helper rules (not helper(...)).
- Placement of with Mocks in Tests: Placing with input as plan inside function call parentheses (e.g., count(rule with input as plan)) is invalid syntax; moved with modifiers to the end of the assertion expression.
- Compile-Time Recursion via Root data: Calling object.get(data, "kms", {}) inside package main caused OPA to traverse data.main (including unit test rules), creating a recursive cycle; resolved by querying the specific path data.kms.approved_customer_managed_key_arns directly.
- Parameterized Set Functions: Rego does not allow contains on parameterized functions (fn(x) contains y) or output variables inside input parentheses; refactored into a single-argument helper function (fn(x) := y) collected via a set comprehension ({y | y := fn(x)}).

2. Multi-Policy Architecture & Test Isolation

- Cross-Policy Collisions in package main: Because all domain policies share package main and append to a unified violations set for Conftest, broad test inputs (such as all-protocol -1 rules or unknown ports/protocols) triggered multiple policies simultaneously (e.g., both SSH NET-001 and RDP NET-002). Isolated unit tests by filtering assertions on v.policy_id.
- Rego v1 Consistency: Missing import rego.v1 caused compilation inconsistencies between OPA unit tests and Conftest CLI runs; standardized import rego.v1 across all policy and test files.
- Parallel Test Timeouts: Running large test suites concurrently under high CPU load exceeded OPA's default 5-second per-test timeout; mitigated by increasing --timeout and avoiding unnecessary not negations on helper rules.

3. Terraform Plan Representation & Provider Edge Cases

- Computed after_unknown False Positives (aws_s3_bucket): In the AWS provider schema, aws_s3_bucket marks deprecated acl and grant attributes as computed: true, populating after_unknown on every bucket. Scoped indeterminate ACL checks strictly to aws_s3_bucket_acl to eliminate false positives.
- Precedence of Known Values Over after_unknown: When an attribute has a known concrete value in after alongside a residual marker in after_unknown, rules must prioritize the known value so confirmed violations take precedence over indeterminate findings.
- Empty after_unknown Objects: Guard clauses checking count(unknown_rules) > index failed when after_unknown was empty ({}); negated helper rules (not is_unknown(...)) instead so missing unknown markers pass cleanly.
- Default Values Masking Unknowns: Using object.get(after, control, false) != true treated unknown (null/omitted) attributes as false (confirmed violation) instead of skipping them for the indeterminate rule; added explicit unknown-marker exclusions before evaluating defaults.
- Cross-Policy Ownership Boundaries: Clarified policy ownership (e.g., AWS-ENC-003 owns storage_encrypted = false on RDS, while AWS-ENC-004 enforces customer-managed KMS keys when encryption is enabled) to prevent duplicate findings.

4. CI/CD & Integration Fixture Management

- Shared Terraform Fixtures Across Policies: Adding new policies (AWS-ENC-002) to an existing policy directory caused the negative (compliant) integration fixture to fail until existing S3 fixtures from NET-004 were updated with compliant encryption configurations.
- Plan-Time Bucket References (.bucket vs .id): Referencing .id on newly planned S3 buckets resolves to (known after apply), causing indeterminate cross-resource correlation; switched to .bucket so bucket names are known at plan time.
- Fail-Fast Diagnostics in Bash (set -euo pipefail): Capturing Conftest's exit code cleanly (set +e / CONFTEST_EXIT_CODE=$? / set -e) ensured CI pipelines print structured JSON findings on failure instead of aborting silently.