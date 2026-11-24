locals {
  account_id = "248908662184"
  region     = "sa-east-1"
  artifacts  = jsondecode(file("${path.module}/../catalog/artifacts.json"))

  records_bucket_name                 = "248908662184-distroless-v2-records-hom"
  conformance_bucket_name             = "248908662184-distroless-v2-conformance-hom"
  conformance_unversioned_bucket_name = "248908662184-distroless-v2-conformance-unversioned-hom"
  conformance_repository_name         = "distroless-v2-conformance"

  records_bucket_arn                 = "arn:aws:s3:::${local.records_bucket_name}"
  conformance_bucket_arn             = "arn:aws:s3:::${local.conformance_bucket_name}"
  conformance_unversioned_bucket_arn = "arn:aws:s3:::${local.conformance_unversioned_bucket_name}"

  tags = {
    ManagedBy   = "Terraform"
    Repository  = "alric-corp/alric-containers-image-base-v2"
    Root        = "infra/hom"
    Environment = "HOM"
  }

  bucket_arns = {
    records                 = local.records_bucket_arn
    conformance             = local.conformance_bucket_arn
    conformance_unversioned = local.conformance_unversioned_bucket_arn
  }

  record_write_resources = {
    records = [
      "${local.records_bucket_arn}/v2/HOM/receipts/*",
      "${local.records_bucket_arn}/v2/HOM/evidence/*",
      "${local.records_bucket_arn}/v2/HOM/releases/*",
      "${local.records_bucket_arn}/v2/HOM/approvals/*",
      "${local.records_bucket_arn}/v2/HOM/evidence/copy-plans/*",
    ]
    conformance = [
      "${local.conformance_bucket_arn}/runs/*/v2/HOM/receipts/*",
      "${local.conformance_bucket_arn}/runs/*/v2/HOM/evidence/*",
    ]
    conformance_unversioned = [
      "${local.conformance_unversioned_bucket_arn}/runs/*/v2/HOM/receipts/*",
      "${local.conformance_unversioned_bucket_arn}/runs/*/v2/HOM/evidence/*",
    ]
  }

  deny_insecure_transport = {
    for bucket, arn in local.bucket_arns : bucket => {
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:*"]
      Resource  = [arn, "${arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }
  }

  deny_unconditional_record_write = {
    for bucket, resources in local.record_write_resources : bucket => {
      Sid       = "DenyUnconditionalRecordWrite"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:PutObject"]
      Resource  = resources
      Condition = { Null = { "s3:if-none-match" = "true" } }
    }
  }

  deny_record_write_with_other_condition = {
    for bucket, resources in local.record_write_resources : bucket => {
      Sid       = "DenyRecordWriteWithOtherCondition"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:PutObject"]
      Resource  = resources
      Condition = {
        Null            = { "s3:if-none-match" = "false" }
        StringNotEquals = { "s3:if-none-match" = "*" }
      }
    }
  }

  promotion_lock_arn = "${local.records_bucket_arn}/v2/HOM/state/promotion-lock.json"

  deny_unconditional_promotion_lock_write = {
    Sid       = "DenyUnconditionalPromotionLockWrite"
    Effect    = "Deny"
    Principal = "*"
    Action    = ["s3:PutObject"]
    Resource  = [local.promotion_lock_arn]
    Condition = {
      Null = {
        "s3:if-none-match" = "true"
        "s3:if-match"      = "true"
      }
    }
  }

  deny_promotion_lock_write_with_other_condition = {
    Sid       = "DenyPromotionLockWriteWithOtherCondition"
    Effect    = "Deny"
    Principal = "*"
    Action    = ["s3:PutObject"]
    Resource  = [local.promotion_lock_arn]
    Condition = {
      Null            = { "s3:if-none-match" = "false" }
      StringNotEquals = { "s3:if-none-match" = "*" }
    }
  }

  deny_versioning_change = {
    for bucket, arn in local.bucket_arns : bucket => {
      Sid       = "DenyVersioningChange"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:PutBucketVersioning"]
      Resource  = [arn]
    }
  }

  records_bucket_policy = {
    Version = "2012-10-17"
    Statement = [
      local.deny_insecure_transport.records,
      local.deny_unconditional_record_write.records,
      local.deny_record_write_with_other_condition.records,
      local.deny_unconditional_promotion_lock_write,
      local.deny_promotion_lock_write_with_other_condition,
      {
        Sid       = "DenyRecordDeletion"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
        Resource  = ["${local.records_bucket_arn}/v2/*"]
      },
      local.deny_versioning_change.records,
      {
        Sid       = "DenyLifecycleConfiguration"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:PutLifecycleConfiguration"]
        Resource  = [local.records_bucket_arn]
      },
    ]
  }

  conformance_bucket_policy = {
    Version = "2012-10-17"
    Statement = [
      local.deny_insecure_transport.conformance,
      local.deny_unconditional_record_write.conformance,
      local.deny_record_write_with_other_condition.conformance,
      local.deny_versioning_change.conformance,
    ]
  }

  conformance_unversioned_bucket_policy = {
    Version = "2012-10-17"
    Statement = [
      local.deny_insecure_transport.conformance_unversioned,
      local.deny_unconditional_record_write.conformance_unversioned,
      local.deny_record_write_with_other_condition.conformance_unversioned,
      local.deny_versioning_change.conformance_unversioned,
    ]
  }

}
