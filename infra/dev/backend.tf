terraform {
  backend "s3" {
    bucket              = "712107929769-distroless-v2-tfstate"
    key                 = "dev/terraform.tfstate"
    region              = "us-east-1"
    use_lockfile        = true
    encrypt             = true
    allowed_account_ids = ["712107929769"]
  }
}
