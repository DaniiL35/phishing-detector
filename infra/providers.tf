# profile comes from AWS_PROFILE (justfile)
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
