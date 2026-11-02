# Bootstrap root: the Terraform state bucket of the V2 and its controls (CL-10
# section 3.2). Its own state moves into this bucket after the first apply (section 8).
locals {
  account_id        = "712107929769"
  state_bucket_name = "712107929769-distroless-v2-tfstate"
  state_bucket_arn  = "arn:aws:s3:::712107929769-distroless-v2-tfstate"

  tags = {
    ManagedBy   = "Terraform"
    Repository  = "alric-corp/alric-containers-image-base-v2"
    Root        = "infra/bootstrap"
    Environment = "DEV"
  }

  # CL-10 section 4.2. Terraform writes the state without If-None-Match and deletes its
  # .tflock object on every operation, so there is no conditional-write or deletion Deny.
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

# Account guard, next to allowed_account_ids in the provider and in the backend.
data "aws_caller_identity" "current" {
  lifecycle {
    postcondition {
      condition     = self.account_id == local.account_id
      error_message = "The credentials do not belong to the DEV account 712107929769."
    }
  }
}

module "state_bucket" {
  source = "../modules/s3-bucket"

  name              = local.state_bucket_name
  versioning        = "Enabled"
  lifecycle_profile = "NONE"
  policy            = jsonencode(local.state_bucket_policy)
  tags              = merge(local.tags, { Purpose = "terraform-state" })
}
