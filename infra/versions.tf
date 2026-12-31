terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.8"
    }
  }

  # The bucket is given at init time, see README.md. It is not created here,
  # because Terraform cannot keep its state in a bucket that it still has to make.
  backend "s3" {
    key          = "valet/terraform.tfstate"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = { app = "valet" }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
