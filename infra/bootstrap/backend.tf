# First apply: local state through an uncommitted backend_override.tf (CL-10
# section 8). Afterwards the state lives in the bucket that this root creates.
terraform {
  backend "s3" {
    bucket              = "712107929769-distroless-v2-tfstate"
    key                 = "bootstrap/terraform.tfstate"
    region              = "us-east-1"
    use_lockfile        = true
    encrypt             = true
    allowed_account_ids = ["712107929769"]
  }
}
