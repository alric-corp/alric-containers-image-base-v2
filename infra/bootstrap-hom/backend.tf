# First apply: use an uncommitted backend_override.tf with local state. Afterwards
# migrate the bootstrap state to this bucket after the 15-minute versioning window.
terraform {
  backend "s3" {
    bucket              = "248908662184-distroless-v2-tfstate"
    key                 = "bootstrap-hom/terraform.tfstate"
    region              = "sa-east-1"
    use_lockfile        = true
    encrypt             = true
    allowed_account_ids = ["248908662184"]
  }
}
