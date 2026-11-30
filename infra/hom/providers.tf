# Credentials come only from the environment of the owner's shell (AWS_PROFILE set
# to the owner's named HOM profile); no profile, key or role appears in code.
provider "aws" {
  region              = "sa-east-1"
  allowed_account_ids = ["248908662184"]
}
