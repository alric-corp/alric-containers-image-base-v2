# Credentials come only from the environment of the owner's shell (AWS_PROFILE set
# to the owner's named profile); no profile, key or role appears in code.
provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["712107929769"]
}
