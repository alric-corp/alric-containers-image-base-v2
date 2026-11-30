terraform {
  backend "s3" {
    bucket              = "248908662184-distroless-v2-tfstate"
    key                 = "hom/terraform.tfstate"
    region              = "sa-east-1"
    use_lockfile        = true
    encrypt             = true
    allowed_account_ids = ["248908662184"]
  }
}
