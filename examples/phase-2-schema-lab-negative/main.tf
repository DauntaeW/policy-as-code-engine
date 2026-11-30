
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

# AWS-ENC-001: Compliant EBS encryption configurations

resource "aws_ebs_volume" "enc001_standalone_compliant" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = true
}

resource "aws_instance" "enc001_instance_compliant" {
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

resource "aws_launch_configuration" "enc001_legacy_compliant" {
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

resource "aws_launch_template" "enc001_template_compliant" {
  name_prefix   = "enc001-compliant-"
  image_id      = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"

  block_device_mappings {
    device_name = "/dev/sdf"

    ebs {
      encrypted = "true"
    }
  }
}

# AWS-ENC-002: Compliant S3 server-side encryption configurations

resource "aws_s3_bucket" "enc002_aes256_compliant" {
  bucket = "policy-engine-enc002-aes256-compliant"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "enc002_aes256_compliant" {
  bucket = aws_s3_bucket.enc002_aes256_compliant.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket" "enc002_kms_compliant" {
  bucket = "policy-engine-enc002-kms-compliant"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "enc002_kms_compliant" {
  bucket = aws_s3_bucket.enc002_kms_compliant.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket" "enc002_dsse_compliant" {
  bucket = "policy-engine-enc002-dsse-compliant"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "enc002_dsse_compliant" {
  bucket = aws_s3_bucket.enc002_dsse_compliant.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms:dsse"
    }
  }
}

# AWS-ENC-003: Compliant RDS storage encryption

resource "aws_db_instance" "enc003_instance_compliant" {
  identifier        = "enc003-instance-compliant"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = true
}

resource "aws_rds_cluster" "enc003_cluster_compliant" {
  cluster_identifier = "enc003-cluster-compliant"
  engine             = "aurora-postgresql"
  storage_encrypted  = true
}