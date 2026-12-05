Policy-as-Code-Engine
|   .gitignore
|   Policy-as-Code Engine Scope.md
|   README.md
|   repository_architecture.md
|   
+---.github
|   \---workflows
|           terraform-evidence.yml
|           
+---artifacts
|   |   latest-failed-run-46309202569.log
|   |   
|   +---net-003
|   |       tfplan.json
|   |       
|   \---net-004
|       |   positive_integration.log
|       |   tfplan.json
|       |   
|       \---downloaded
|               tfplan.json
|               
+---docs
|   |   CONTRIBUTING.md
|   |   LESSONS_LEARNT.md
|   |   POLICY-DEVELOPMENT-STANDARD.md
|   |   POLICY_CATALOG.md
|   |   POLICY_CONTRACT.md
|   |   POLICY_VERSIONING.md
|   |   THREAT_MODEL.md
|   |   
|   \---decisions
|           AWS-ENC-001.md
|           AWS-ENC-002.md
|           AWS-ENC-003.md
|           AWS-ENC-004.md
|           AWS-GOV-001.md
|           AWS-GOV-002.md
|           AWS-GOV-003.md
|           AWS-GOV-004.md
|           AWS-NET-001.md
|           AWS-NET-002.md
|           AWS-NET-003.md
|           AWS-NET-004.md
|           
+---examples
|   +---phase-1-lab
|   |   |   main.tf
|   |   |   tfplan
|   |   |   tfplan.json
|   |   |   
|   |   \---policies
|   |           environment.rego
|   |           
|   +---phase-2-schema-lab
|   |   |   .terraform.lock.hcl
|   |   |   main.tf
|   |   |   provider-schema.json
|   |   |   s3-schema-lab.tf
|   |   |   terraform-debug.log
|   |   |   tfplan
|   |   |   tfplan.json
|   |   |   
|   |   \---.terraform
|   |       \---providers
|   |           \---registry.terraform.io
|   |               \---hashicorp
|   |                   \---aws
|   |                       \---6.73.0
|   |                           \---windows_amd64
|   |                                   LICENSE.txt
|   |                                   terraform-provider-aws_v6.73.0_x5.exe
|   |                                   
|   +---phase-2-schema-lab-negative
|   |       .terraform.lock.hcl
|   |       main.tf
|   |       s3-schema-lab.tf
|   |       
|   \---terraform-consumer
\---policies
    +---encryption
    |   |   aws_enc_001.rego
    |   |   aws_enc_002.rego
    |   |   aws_enc_003.rego
    |   |   aws_enc_004.rego
    |   |   
    |   +---data
    |   |       kms_approved_keys.yaml
    |   |       
    |   \---tests
    |           aws_enc_001_test.rego
    |           aws_enc_002_test.rego
    |           aws_enc_003_test.rego
    |           aws_enc_004_test.rego
    |           
    +---governance
    |   |   aws_gov_001.rego
    |   |   aws_gov_002.rego
    |   |   aws_gov_003.rego
    |   |   aws_gov_004.rego
    |   |   governance_common.rego
    |   |   
    |   \---tests
    |           aws_gov_001_test.rego
    |           aws_gov_002_test.rego
    |           aws_gov_003_test.rego
    |           aws_gov_004_test.rego
    |           
    \---network
        |   aws_net_001.rego
        |   aws_net_002.rego
        |   aws_net_003.rego
        |   aws_net_004.rego
        |   
        \---tests
                aws_net_001_test.rego
                aws_net_002_test.rego
                aws_net_003_test.rego
                aws_net_004_test.rego