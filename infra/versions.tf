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

locals {
  name      = "phishing-detector"
  region    = "eu-north-1" # the backend above can't use it
  instances = 2
  app_port  = 8000
}

provider "aws" {
  region = local.region

  default_tags {
    tags = {
      Project   = local.name
      ManagedBy = "terraform"
      Stack     = "main"
    }
  }
}
