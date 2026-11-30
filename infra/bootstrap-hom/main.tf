data "aws_caller_identity" "current" {
  lifecycle {
    postcondition {
      condition     = self.account_id == local.account_id
      error_message = "The credentials do not belong to the HOM account 248908662184."
    }
  }
}

module "state_bucket" {
  source = "../modules/s3-bucket"

  name                = local.state_bucket_name
  versioning          = "Enabled"
  lifecycle_profile   = "NONE"
  policy              = jsonencode(local.state_bucket_policy)
  object_lock_enabled = false
  tags                = merge(local.tags, { Purpose = "terraform-state" })
}
