
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.73.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "testing"
  secret_key                  = "testing"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

# 1. Inline ingress rules
resource "aws_security_group" "inline" {
  name        = "schema-lab-inline"
  description = "Schema inspection only"
  vpc_id      = "vpc-0123456789abcdef0"

  ingress {
    description      = "Restricted SSH IPv4 and IPv6"
    from_port        = 22
    to_port          = 22
    protocol         = "tcp"
    cidr_blocks      = ["203.0.113.10/32"]
    ipv6_cidr_blocks = ["2001:db8::10/128"]
  }

  ingress {
    description      = "Restricted RDP IPv4 and IPv6"
    from_port        = 3389
    to_port          = 3389
    protocol         = "tcp"
    cidr_blocks      = ["203.0.113.10/32"]
    ipv6_cidr_blocks = ["2001:db8::10/128"]
  }

  # NET-003 database schema probes

  ingress {
    description      = "PostgreSQL 5432 - schema probe"
    from_port        = 5432
    to_port          = 5432
    protocol         = "tcp"
    cidr_blocks      = ["203.0.113.10/32"]
    ipv6_cidr_blocks = ["2001:db8::10/128"]
  }

  ingress {
    description      = "MySQL 3306 - schema probe"
    from_port        = 3306
    to_port          = 3306
    protocol         = "tcp"
    cidr_blocks      = ["203.0.113.10/32"]
    ipv6_cidr_blocks = ["2001:db8::10/128"]
  }

  ingress {
    description      = "SQL Server 1433 - schema probe"
    from_port        = 1433
    to_port          = 1433
    protocol         = "tcp"
    cidr_blocks      = ["203.0.113.10/32"]
    ipv6_cidr_blocks = ["2001:db8::10/128"]
  }
}

# 2. Modern standalone ingress rules
resource "aws_security_group" "modern" {
  name        = "schema-lab-modern"
  description = "Schema inspection only"
  vpc_id      = "vpc-0123456789abcdef0"
}

resource "aws_vpc_security_group_ingress_rule" "modern_ipv4" {
  security_group_id = aws_security_group.modern.id
  description       = "Restricted SSH IPv4"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "203.0.113.10/32"
}

resource "aws_vpc_security_group_ingress_rule" "modern_ipv6" {
  security_group_id = aws_security_group.modern.id
  description       = "Restricted SSH IPv6"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv6         = "2001:db8::10/128"
}

resource "aws_vpc_security_group_ingress_rule" "modern_rdp_ipv4" {
  security_group_id = aws_security_group.modern.id
  description       = "Restricted RDP IPv4"
  ip_protocol       = "tcp"
  from_port         = 3389
  to_port           = 3389
  cidr_ipv4         = "203.0.113.10/32"
}

resource "aws_vpc_security_group_ingress_rule" "modern_rdp_ipv6" {
  security_group_id = aws_security_group.modern.id
  description       = "Restricted RDP IPv6"
  ip_protocol       = "tcp"
  from_port         = 3389
  to_port           = 3389
  cidr_ipv6         = "2001:db8::10/128"
}

# NET-003 database schema probes - modern resources

# PostgreSQL
resource "aws_vpc_security_group_ingress_rule" "modern_postgres_ipv4" {
  security_group_id = aws_security_group.modern.id
  description       = "PostgreSQL 5432 schema probe IPv4"
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
  cidr_ipv4         = "203.0.113.10/32"
}

resource "aws_vpc_security_group_ingress_rule" "modern_postgres_ipv6" {
  security_group_id = aws_security_group.modern.id
  description       = "PostgreSQL 5432 schema probe IPv6"
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
  cidr_ipv6         = "2001:db8::10/128"
}

# MySQL
resource "aws_vpc_security_group_ingress_rule" "modern_mysql_ipv4" {
  security_group_id = aws_security_group.modern.id
  description       = "MySQL 3306 schema probe IPv4"
  ip_protocol       = "tcp"
  from_port         = 3306
  to_port           = 3306
  cidr_ipv4         = "203.0.113.10/32"
}

resource "aws_vpc_security_group_ingress_rule" "modern_mysql_ipv6" {
  security_group_id = aws_security_group.modern.id
  description       = "MySQL 3306 schema probe IPv6"
  ip_protocol       = "tcp"
  from_port         = 3306
  to_port           = 3306
  cidr_ipv6         = "2001:db8::10/128"
}

# SQL Server
resource "aws_vpc_security_group_ingress_rule" "modern_sqlserver_ipv4" {
  security_group_id = aws_security_group.modern.id
  description       = "SQL Server 1433 schema probe IPv4"
  ip_protocol       = "tcp"
  from_port         = 1433
  to_port           = 1433
  cidr_ipv4         = "203.0.113.10/32"
}

resource "aws_vpc_security_group_ingress_rule" "modern_sqlserver_ipv6" {
  security_group_id = aws_security_group.modern.id
  description       = "SQL Server 1433 schema probe IPv6"
  ip_protocol       = "tcp"
  from_port         = 1433
  to_port           = 1433
  cidr_ipv6         = "2001:db8::10/128"
}

# 3. Legacy standalone ingress rules
resource "aws_security_group" "legacy" {
  name        = "schema-lab-legacy"
  description = "Schema inspection only"
  vpc_id      = "vpc-0123456789abcdef0"
}

resource "aws_security_group_rule" "legacy_ipv4" {
  type              = "ingress"
  security_group_id = aws_security_group.legacy.id
  description       = "Restricted SSH IPv4"
  protocol          = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_blocks       = ["203.0.113.10/32"]
}

resource "aws_security_group_rule" "legacy_ipv6" {
  type              = "ingress"
  security_group_id = aws_security_group.legacy.id
  description       = "Restricted SSH IPv6"
  protocol          = "tcp"
  from_port         = 22
  to_port           = 22
  ipv6_cidr_blocks  = ["2001:db8::10/128"]
}

resource "aws_security_group_rule" "legacy_rdp_ipv4" {
  type              = "ingress"
  security_group_id = aws_security_group.legacy.id
  description       = "Restricted RDP IPv4"
  protocol          = "tcp"
  from_port         = 3389
  to_port           = 3389
  cidr_blocks       = ["203.0.113.10/32"]
}

resource "aws_security_group_rule" "legacy_rdp_ipv6" {
  type              = "ingress"
  security_group_id = aws_security_group.legacy.id
  description       = "Restricted RDP IPv6"
  protocol          = "tcp"
  from_port         = 3389
  to_port           = 3389
  ipv6_cidr_blocks  = ["2001:db8::10/128"]
}

# NET-003 database schema probes - legacy resources

# PostgreSQL
resource "aws_security_group_rule" "legacy_postgres_ipv4" {
  type              = "ingress"
  security_group_id = aws_security_group.legacy.id
  description       = "PostgreSQL 5432 schema probe IPv4"
  protocol          = "tcp"
  from_port         = 5432
  to_port           = 5432
  cidr_blocks       = ["203.0.113.10/32"]
}

resource "aws_security_group_rule" "legacy_postgres_ipv6" {
  type              = "ingress"
  security_group_id = aws_security_group.legacy.id
  description       = "PostgreSQL 5432 schema probe IPv6"
  protocol          = "tcp"
  from_port         = 5432
  to_port           = 5432
  ipv6_cidr_blocks  = ["2001:db8::10/128"]
}

# MySQL
resource "aws_security_group_rule" "legacy_mysql_ipv4" {
  type              = "ingress"
  security_group_id = aws_security_group.legacy.id
  description       = "MySQL 3306 schema probe IPv4"
  protocol          = "tcp"
  from_port         = 3306
  to_port           = 3306
  cidr_blocks       = ["203.0.113.10/32"]
}

resource "aws_security_group_rule" "legacy_mysql_ipv6" {
  type              = "ingress"
  security_group_id = aws_security_group.legacy.id
  description       = "MySQL 3306 schema probe IPv6"
  protocol          = "tcp"
  from_port         = 3306
  to_port           = 3306
  ipv6_cidr_blocks  = ["2001:db8::10/128"]
}

# SQL Server
resource "aws_security_group_rule" "legacy_sqlserver_ipv4" {
  type              = "ingress"
  security_group_id = aws_security_group.legacy.id
  description       = "SQL Server 1433 schema probe IPv4"
  protocol          = "tcp"
  from_port         = 1433
  to_port           = 1433
  cidr_blocks       = ["203.0.113.10/32"]
}

resource "aws_security_group_rule" "legacy_sqlserver_ipv6" {
  type              = "ingress"
  security_group_id = aws_security_group.legacy.id
  description       = "SQL Server 1433 schema probe IPv6"
  protocol          = "tcp"
  from_port         = 1433
  to_port           = 1433
  ipv6_cidr_blocks  = ["2001:db8::10/128"]
}

# AWS-ENC-001: EBS plan representation probes

resource "aws_ebs_volume" "enc001_standalone" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = true
}

resource "aws_instance" "enc001_instance" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  root_block_device {
    encrypted = true
  }

  ebs_block_device {
    device_name = "/dev/sdf"
    volume_size = 8
    encrypted   = true
  }
}

resource "aws_launch_configuration" "enc001_legacy" {
  image_id      = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  root_block_device {
    encrypted = true
  }

  ebs_block_device {
    device_name = "/dev/sdf"
    volume_size = 8
    encrypted   = true
  }
}

resource "aws_launch_template" "enc001_template" {
  name_prefix   = "enc001-schema-probe-"
  image_id      = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  block_device_mappings {
    device_name = "/dev/sdf"

    ebs {
      encrypted = true
    }
  }
}


# AWS-ENC-001: Explicit false probes

resource "aws_ebs_volume" "enc001_standalone_false" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = false
}

resource "aws_instance" "enc001_instance_false" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  root_block_device {
    encrypted = false
  }

  ebs_block_device {
    device_name = "/dev/sdf"
    volume_size = 8
    encrypted   = false
  }
}

resource "aws_launch_configuration" "enc001_legacy_false" {
  image_id      = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  root_block_device {
    encrypted = false
  }

  ebs_block_device {
    device_name = "/dev/sdf"
    volume_size = 8
    encrypted   = false
  }
}

resource "aws_launch_template" "enc001_template_false" {
  name_prefix   = "enc001-false-probe-"
  image_id      = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  block_device_mappings {
    device_name = "/dev/sdf"

    ebs {
      encrypted = "false"
    }
  }
}

# AWS-ENC-001: Omitted encryption attribute probes

resource "aws_ebs_volume" "enc001_standalone_omitted" {
  availability_zone = "us-east-1a"
  size              = 8
}

resource "aws_instance" "enc001_instance_omitted" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  root_block_device {}

  ebs_block_device {
    device_name = "/dev/sdf"
    volume_size = 8
  }
}

resource "aws_launch_configuration" "enc001_legacy_omitted" {
  image_id      = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  root_block_device {}

  ebs_block_device {
    device_name = "/dev/sdf"
    volume_size = 8
  }
}

resource "aws_launch_template" "enc001_template_omitted" {
  name_prefix   = "enc001-omitted-probe-"
  image_id      = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  block_device_mappings {
    device_name = "/dev/sdf"

    ebs {}
  }
}

# AWS-ENC-002: S3 server-side encryption plan representation probes

resource "aws_s3_bucket" "enc002_aes256" {
  bucket = "policy-engine-enc002-aes256-probe"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "enc002_aes256" {
  bucket = aws_s3_bucket.enc002_aes256.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket" "enc002_kms" {
  bucket = "policy-engine-enc002-kms-probe"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "enc002_kms" {
  bucket = aws_s3_bucket.enc002_kms.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket" "enc002_dsse" {
  bucket = "policy-engine-enc002-dsse-probe"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "enc002_dsse" {
  bucket = aws_s3_bucket.enc002_dsse.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms:dsse"
    }
  }
}

# Bucket without an encryption configuration
resource "aws_s3_bucket" "enc002_missing_encryption" {
  bucket = "policy-engine-enc002-missing-probe"
}


# Provide compliant encryption for existing NET-004 S3 fixtures.
# These buckets are used for network-policy testing and should
# not generate unrelated ENC-002 findings.

resource "aws_s3_bucket_server_side_encryption_configuration" "net004_acl" {
  bucket = aws_s3_bucket.net004_acl.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "net004_policy" {
  bucket = aws_s3_bucket.net004_policy.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# RDS DB instances

resource "aws_db_instance" "enc003_instance_enabled" {
  identifier        = "enc003-instance-enabled"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = true
}

resource "aws_db_instance" "enc003_instance_disabled" {
  identifier        = "enc003-instance-disabled"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = false
}

resource "aws_db_instance" "enc003_instance_omitted" {
  identifier     = "enc003-instance-omitted"
  engine         = "postgres"
  instance_class = "db.t3.micro"
}

# RDS clusters

resource "aws_rds_cluster" "enc003_cluster_enabled" {
  cluster_identifier = "enc003-cluster-enabled"
  engine             = "aurora-postgresql"
  storage_encrypted  = true
}

resource "aws_rds_cluster" "enc003_cluster_disabled" {
  cluster_identifier = "enc003-cluster-disabled"
  engine             = "aurora-postgresql"
  storage_encrypted  = false
}

resource "aws_rds_cluster" "enc003_cluster_omitted" {
  cluster_identifier = "enc003-cluster-omitted"
  engine             = "aurora-postgresql"
}


locals {
  enc004_approved_cmk_arn = "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-1111-1111-111111111111"
  enc004_unapproved_key_arn = "arn:aws:kms:us-east-1:111122223333:key/22222222-2222-2222-2222-222222222222"
}

# Produces an unknown KMS key ARN during planning.
resource "aws_kms_key" "enc004_unknown" {
  description         = "ENC-004 unknown-value plan probe"
  enable_key_rotation = true
}

# EBS: approved customer-managed key
resource "aws_ebs_volume" "enc004_volume_cmk" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = true
  kms_key_id        = local.enc004_approved_cmk_arn

  tags = {
    DataClassification = "Sensitive"
  }
}

# EBS: unapproved key
resource "aws_ebs_volume" "enc004_volume_unapproved_key" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = true
  kms_key_id        = "arn:aws:kms:us-east-1:111122223333:key/33333333-3333-3333-3333-333333333333"

  tags = {
    DataClassification = "Sensitive"
  }
}

# EBS: unknown key
resource "aws_ebs_volume" "enc004_volume_unknown" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = true
  kms_key_id        = aws_kms_key.enc004_unknown.arn

  tags = {
    DataClassification = "Sensitive"
  }
}

# EC2: volume_tags classification with root and attached EBS devices
resource "aws_instance" "enc004_instance_volume_tags" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  volume_tags = {
    DataClassification = "Sensitive"
  }

  root_block_device {
    encrypted  = true
    kms_key_id = local.enc004_approved_cmk_arn
  }

  ebs_block_device {
    device_name = "/dev/sdf"
    volume_size = 8
    encrypted   = true
    kms_key_id  = local.enc004_approved_cmk_arn
  }
}

# EC2: root block device's own tags
resource "aws_instance" "enc004_instance_root_tags" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  root_block_device {
    encrypted  = true
    kms_key_id = "arn:aws:kms:us-east-1:111122223333:key/33333333-3333-3333-3333-333333333333"

    tags = {
      DataClassification = "Sensitive"
    }
  }
}

# EC2: attached EBS device's own tags and unknown key
resource "aws_instance" "enc004_instance_ebs_tags" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  ebs_block_device {
    device_name = "/dev/sdf"
    volume_size = 8
    encrypted   = true
    kms_key_id  = aws_kms_key.enc004_unknown.arn

    tags = {
      DataClassification = "Sensitive"
    }
  }
}

# Launch Template: volume classification and approved CMK
resource "aws_launch_template" "enc004_template_cmk" {
  name_prefix   = "enc004-cmk-"
  image_id      = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  tag_specifications {
    resource_type = "volume"

    tags = {
      DataClassification = "Sensitive"
    }
  }

  block_device_mappings {
    device_name = "/dev/sdf"

    ebs {
      encrypted  = "true"
      kms_key_id = local.enc004_approved_cmk_arn
    }
  }
}

# Launch Template: unapproved key
resource "aws_launch_template" "enc004_template_unapproved_key" {
  name_prefix   = "enc004-unapproved-"
  image_id      = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  tag_specifications {
    resource_type = "volume"

    tags = {
      DataClassification = "Sensitive"
    }
  }

  block_device_mappings {
    device_name = "/dev/sdf"

    ebs {
      encrypted  = "true"
      kms_key_id = "arn:aws:kms:us-east-1:111122223333:key/33333333-3333-3333-3333-333333333333"
    }
  }
}

# S3: approved customer-managed key
resource "aws_s3_bucket" "enc004_s3_cmk" {
  bucket = "policy-engine-enc004-s3-cmk"

  tags = {
    DataClassification = "Sensitive"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "enc004_s3_cmk" {
  bucket = aws_s3_bucket.enc004_s3_cmk.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = local.enc004_approved_cmk_arn
    }
  }
}

# S3: unapproved key
resource "aws_s3_bucket" "enc004_s3_unapproved_key" {
  bucket = "policy-engine-enc004-s3-unapproved-key"

  tags = {
    DataClassification = "Sensitive"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "enc004_s3_unapproved_key" {
  bucket = aws_s3_bucket.enc004_s3_unapproved_key.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = "arn:aws:kms:us-east-1:111122223333:key/33333333-3333-3333-3333-333333333333"
    }
  }
}

# RDS instance: approved CMK
resource "aws_db_instance" "enc004_rds_instance_cmk" {
  identifier        = "enc004-rds-instance-cmk"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = true
  kms_key_id        = local.enc004_approved_cmk_arn

  tags = {
    DataClassification = "Sensitive"
  }
}

# RDS instance: unapproved key
resource "aws_db_instance" "enc004_rds_instance_unapproved_key" {
  identifier        = "enc004-rds-instance-unapproved"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = true
  kms_key_id        = "arn:aws:kms:us-east-1:111122223333:key/33333333-3333-3333-3333-333333333333"

  tags = {
    DataClassification = "Sensitive"
  }
}

# RDS cluster: approved CMK
resource "aws_rds_cluster" "enc004_rds_cluster_cmk" {
  cluster_identifier = "enc004-rds-cluster-cmk"
  engine             = "aurora-postgresql"
  storage_encrypted  = true
  kms_key_id         = local.enc004_approved_cmk_arn

  tags = {
    DataClassification = "Sensitive"
  }
}

# RDS cluster: unknown key
resource "aws_rds_cluster" "enc004_rds_cluster_unknown" {
  cluster_identifier = "enc004-rds-cluster-unknown"
  engine             = "aurora-postgresql"
  storage_encrypted  = true
  kms_key_id         = aws_kms_key.enc004_unknown.arn

  tags = {
    DataClassification = "Sensitive"
  }
}

# ============================================================
# GOVERNANCE STEP 2: Terraform plan representation probes
# ============================================================

locals {
  gov_step2_probe_tags = {
    Environment = "DEV"
    Owner       = ""
    Project     = "   "
  }
  gov001_probe_tags = {
    Environment = "dev"
    Owner       = "platform"
  }
}

# GOV-001 / GOV-003 / GOV-004 / GOV-002
# EBS: explicit tags and Name tag
resource "aws_ebs_volume" "gov_step2_ebs" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = true
  
  tags = merge(local.gov_step2_probe_tags, {
    Name = "Gov_Probe_EBS"
  })
}

# EC2: explicit tags and Name tag
resource "aws_instance" "gov_step2_instance" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  tags = merge(local.gov_step2_probe_tags, {
    Name = "Gov_Probe_EC2"
  })
}

# Launch Template: explicit name
resource "aws_launch_template" "gov_step2_template_name" {
  name          = "Gov_Probe_LT"
  image_id      = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  tags = local.gov_step2_probe_tags
}

# Launch Template: generated name
resource "aws_launch_template" "gov_step2_template_prefix" {
  name_prefix   = "gov-step2-lt-"
  image_id      = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  tags = local.gov_step2_probe_tags
}

# S3: explicit bucket name
resource "aws_s3_bucket" "gov_step2_bucket" {
  bucket = "policy-engine-gov-step2-bucket"

  tags = local.gov_step2_probe_tags
}

resource "aws_s3_bucket_server_side_encryption_configuration" "gov_step2_bucket" {
  bucket = aws_s3_bucket.gov_step2_bucket.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# RDS DB instance: explicit identifier
resource "aws_db_instance" "gov_step2_db" {
  identifier     = "gov-step2-db"
  engine         = "postgres"
  instance_class = "db.t3.micro"

  tags = local.gov_step2_probe_tags
}

# RDS DB instance: generated identifier
resource "aws_db_instance" "gov_step2_db_prefix" {
  identifier_prefix = "gov-step2-db-"
  engine             = "postgres"
  instance_class     = "db.t3.micro"

  tags = local.gov_step2_probe_tags
}

# RDS cluster: explicit identifier
resource "aws_rds_cluster" "gov_step2_cluster" {
  cluster_identifier = "gov-step2-cluster"
  engine             = "aurora-postgresql"
  storage_encrypted = true

  tags = local.gov_step2_probe_tags
}

# RDS cluster: generated identifier
resource "aws_rds_cluster" "gov_step2_cluster_prefix" {
  cluster_identifier_prefix = "gov-step2-cluster-"
  engine                    = "aurora-postgresql"
  storage_encrypted = true

  tags = local.gov_step2_probe_tags
}

# Security Group: explicit name
resource "aws_security_group" "gov_step2_sg_name" {
  name        = "Gov_Probe_SG"
  description = "Governance plan representation probe"
  vpc_id      = "vpc-0123456789abcdef0"

  tags = local.gov_step2_probe_tags
}

# Security Group: generated name
resource "aws_security_group" "gov_step2_sg_prefix" {
  name_prefix = "gov-step2-sg-"
  description = "Governance generated-name plan probe"
  vpc_id      = "vpc-0123456789abcdef0"

  tags = local.gov_step2_probe_tags
}


# ============================================================
# GOVERNANCE STEP 9: GOV-001 positive integration probes
# Each resource intentionally omits the Project tag.
# All other governance and encryption settings are compliant.
# ============================================================

# EBS Volume
resource "aws_ebs_volume" "gov001_ebs" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = true

  tags = merge(local.gov001_probe_tags, {
    Name = "gov001-ebs-volume"
  })
}

# EC2 Instance
resource "aws_instance" "gov001_instance" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  root_block_device {
    encrypted = true
  }

  tags = merge(local.gov001_probe_tags, {
    Name = "gov001-ec2-instance"
  })
}

# Launch Template
resource "aws_launch_template" "gov001_template" {
  name_prefix   = "gov001-launch-template-"
  image_id      = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  tags = local.gov001_probe_tags

  block_device_mappings {
    device_name = "/dev/sdf"

    ebs {
      encrypted = "true"
    }
  }
}

# S3 Bucket
resource "aws_s3_bucket" "gov001_bucket" {
  bucket = "policy-engine-gov001-bucket"

  tags = local.gov001_probe_tags
}

# Keep the S3 probe compliant with ENC-002.
resource "aws_s3_bucket_server_side_encryption_configuration" "gov001_s3" {
  bucket = aws_s3_bucket.gov001_bucket.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# RDS DB Instance
resource "aws_db_instance" "gov001_db" {
  identifier        = "gov001-db-instance"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = true

  tags = local.gov001_probe_tags
}

# RDS Cluster
resource "aws_rds_cluster" "gov001_cluster" {
  cluster_identifier = "gov001-rds-cluster"
  engine             = "aurora-postgresql"
  storage_encrypted  = true

  tags = local.gov001_probe_tags
}

# Security Group
resource "aws_security_group" "gov001_security_group" {
  name        = "gov001-security-group"
  description = "GOV-001 positive integration probe"
  vpc_id      = "vpc-0123456789abcdef0"

  tags = local.gov001_probe_tags
}

# ============================================================
# AWS-ENC-005: EFS Terraform plan representation probes
# ============================================================

# Probe 1: Explicit encryption enabled
resource "aws_efs_file_system" "enc005_encrypted" {
  creation_token = "enc005-encrypted"
  encrypted      = true

  tags = {
    Name = "enc005-encrypted"
  }
}

# Probe 2: Explicit encryption disabled
resource "aws_efs_file_system" "enc005_unencrypted" {
  creation_token = "enc005-unencrypted"
  encrypted      = false

  tags = {
    Name = "enc005-unencrypted"
  }
}

# Probe 3: Encryption attribute omitted
resource "aws_efs_file_system" "enc005_omitted" {
  creation_token = "enc005-omitted"

  tags = {
    Name = "enc005-omitted"
  }
}
