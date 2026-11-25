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
