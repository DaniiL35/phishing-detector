terraform {
  required_version = ">= 1.16"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.74"
    }
  }

  # the bucket is set by `just bootstrap`
  backend "s3" {
    key          = "infra/terraform.tfstate"
    region       = "eu-north-1"
    use_lockfile = true
    encrypt      = true
  }
}

# profile comes from AWS_PROFILE (set it in your shell)
provider "aws" {
  region = "eu-north-1"

  default_tags {
    tags = {
      Project   = "phishing-detector"
      ManagedBy = "terraform"
      Stack     = "main"
    }
  }
}
