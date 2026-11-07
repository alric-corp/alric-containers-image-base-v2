# Names, ARNs, tags and managed policy documents of the DEV root (CL-10 sections 3, 4
# and 6.5). ARNs are literal text built from the names, so they are known at plan time.
# The operator role is external: its trust and permission documents are normative
# fixtures under tests/expected, never a resource, import or data source of this root.
locals {
  account_id = "712107929769"
  region     = "us-east-1"
  artifacts  = jsondecode(file("${path.module}/../catalog/artifacts.json"))

  records_bucket_name                 = "712107929769-distroless-v2-records-dev"
  conformance_bucket_name             = "712107929769-distroless-v2-conformance-dev"
  conformance_unversioned_bucket_name = "712107929769-distroless-v2-conformance-unversioned-dev"
  conformance_repository_name         = "distroless-v2-conformance"
  absent_conformance_repository_name  = "distroless-v2-conformance-absent" # G8: never created
  operator_role_name                  = "itau-github-repo-factory-distroless-v2"

  records_bucket_arn                 = "arn:aws:s3:::${local.records_bucket_name}"
  conformance_bucket_arn             = "arn:aws:s3:::${local.conformance_bucket_name}"
  conformance_unversioned_bucket_arn = "arn:aws:s3:::${local.conformance_unversioned_bucket_name}"
  operator_role_arn                  = "arn:aws:iam::${local.account_id}:role/${local.operator_role_name}"

  tags = {
    ManagedBy   = "Terraform"
    Repository  = "alric-corp/alric-containers-image-base-v2"
    Root        = "infra/dev"
    Environment = "DEV"
  }

  # Statements that the three DEV bucket policies share (CL-10 sections 4.3 to 4.5).
  bucket_arns = {
    records                 = local.records_bucket_arn
    conformance             = local.conformance_bucket_arn
    conformance_unversioned = local.conformance_unversioned_bucket_arn
  }

  # Receipts and evidence are create-once; state keys (v2/<ENV>/state/...) are mutable
  # and match neither pattern. The conformance buckets mirror them under runs/*/.
  record_write_resources = {
    records = [
      "${local.records_bucket_arn}/v2/*/receipts/*",
      "${local.records_bucket_arn}/v2/*/evidence/*",
      "${local.records_bucket_arn}/v2/*/releases/*",
      "${local.records_bucket_arn}/v2/*/approvals/*",
    ]
    conformance = [
      "${local.conformance_bucket_arn}/runs/*/v2/*/receipts/*",
      "${local.conformance_bucket_arn}/runs/*/v2/*/evidence/*",
    ]
    conformance_unversioned = [
      "${local.conformance_unversioned_bucket_arn}/runs/*/v2/*/receipts/*",
      "${local.conformance_unversioned_bucket_arn}/runs/*/v2/*/evidence/*",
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

  deny_versioning_change = {
    for bucket, arn in local.bucket_arns : bucket => {
      Sid       = "DenyVersioningChange"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:PutBucketVersioning"]
      Resource  = [arn]
    }
  }

  # CL-10 section 4.3.
  records_bucket_policy = {
    Version = "2012-10-17"
    Statement = [
      local.deny_insecure_transport.records,
      local.deny_unconditional_record_write.records,
      local.deny_record_write_with_other_condition.records,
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

  # CL-10 section 4.4: deletions are allowed, the lifecycles clean up in one to two days.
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
