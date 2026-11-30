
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