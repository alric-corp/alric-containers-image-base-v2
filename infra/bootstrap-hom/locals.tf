locals {
  account_id        = "248908662184"
  state_bucket_name = "248908662184-distroless-v2-tfstate"
  state_bucket_arn  = "arn:aws:s3:::248908662184-distroless-v2-tfstate"

  tags = {
    ManagedBy   = "Terraform"
    Repository  = "alric-corp/alric-containers-image-base-v2"
    Root        = "infra/bootstrap-hom"
    Environment = "HOM"
  }

  state_bucket_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:*"]
        Resource  = [local.state_bucket_arn, "${local.state_bucket_arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "DenyVersioningChange"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:PutBucketVersioning"]
        Resource  = [local.state_bucket_arn]
      },
      {
        Sid       = "DenyLifecycleConfiguration"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:PutLifecycleConfiguration"]
        Resource  = [local.state_bucket_arn]
      },
    ]
  }
}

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
