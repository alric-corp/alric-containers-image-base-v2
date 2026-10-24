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
  conformance_role_name               = "distroless-v2-dev-conformance"
  operator_role_name                  = "itau-github-repo-factory-distroless-v2"

  records_bucket_arn                 = "arn:aws:s3:::${local.records_bucket_name}"
  conformance_bucket_arn             = "arn:aws:s3:::${local.conformance_bucket_name}"
  conformance_unversioned_bucket_arn = "arn:aws:s3:::${local.conformance_unversioned_bucket_name}"
  repository_arn_prefix              = "arn:aws:ecr:${local.region}:${local.account_id}:repository/"
  image_base_repository_arns         = [for artifact in local.artifacts : "${local.repository_arn_prefix}image-base-${artifact}"]
  conformance_repository_arn         = "${local.repository_arn_prefix}${local.conformance_repository_name}"
  absent_conformance_repository_arn  = "${local.repository_arn_prefix}${local.absent_conformance_repository_name}"
  conformance_role_arn               = "arn:aws:iam::${local.account_id}:role/${local.conformance_role_name}"
  operator_role_arn                  = "arn:aws:iam::${local.account_id}:role/${local.operator_role_name}"

  session_name_patterns = {
    conformance = ["kiro-*"]
  }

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

  # CL-10 section 4.6: exact IAM principals approved by the owner, in ascending order.
  conformance_trust_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AssumeByNamedPrincipalsWithSessionName"
        Effect    = "Allow"
        Principal = { AWS = sort(var.trusted_principal_arns.conformance) }
        Action    = ["sts:AssumeRole"]
        Condition = { StringLike = { "sts:RoleSessionName" = local.session_name_patterns.conformance } }
      },
    ]
  }

  # CL-10 section 4.8: conformance resources only, objects only under runs/, and three
  # reads of the reserved absent repository, which nothing ever creates.
  conformance_permission_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ConformanceBuckets"
        Effect = "Allow"
        Action = [
          "s3:GetBucketPolicy",
          "s3:GetBucketVersioning",
          "s3:ListBucket",
          "s3:ListBucketVersions",
        ]
        Resource = [local.conformance_bucket_arn, local.conformance_unversioned_bucket_arn]
      },
      {
        Sid    = "ConformanceObjects"
        Effect = "Allow"
        Action = [
          "s3:DeleteObject",
          "s3:DeleteObjectVersion",
          "s3:GetObject",
          "s3:GetObjectVersion",
          "s3:PutObject",
        ]
        Resource = ["${local.conformance_bucket_arn}/runs/*", "${local.conformance_unversioned_bucket_arn}/runs/*"]
      },
      {
        Sid    = "ConformanceRepository"
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:BatchDeleteImage",
          "ecr:BatchGetImage",
          "ecr:CompleteLayerUpload",
          "ecr:DescribeImages",
          "ecr:DescribeRepositories",
          "ecr:InitiateLayerUpload",
          "ecr:PutImage",
          "ecr:UploadLayerPart",
        ]
        Resource = [local.conformance_repository_arn]
      },
      {
        Sid      = "AbsentConformanceRepositoryRead"
        Effect   = "Allow"
        Action   = ["ecr:BatchGetImage", "ecr:DescribeImages", "ecr:DescribeRepositories"]
        Resource = [local.absent_conformance_repository_arn]
      },
    ]
  }
}
