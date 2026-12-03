# HOM root (CL-10 HOM extension): its state is isolated, the operator role and OIDC
# provider are external, and no IAM resource is created or imported here.
data "aws_caller_identity" "current" {
  lifecycle {
    postcondition {
      condition     = self.account_id == local.account_id
      error_message = "The credentials do not belong to the HOM account 248908662184."
    }
    postcondition {
      condition     = module.retention_readiness.records_lifecycle_profile == "NONE"
      error_message = "The initial HOM foundation preserves all records with the RD-02 gate closed."
    }
    postcondition {
      condition     = module.retention_readiness.image_base_lifecycle_policy == null
      error_message = "The initial HOM foundation preserves all image-base manifests with the RD-06 gate closed."
    }
  }
}

module "retention_readiness" {
  source = "../modules/hom-retention-readiness"

  records_retention_ready     = false
  image_base_lifecycle_ready  = false
  records_lifecycle_profile   = "NONE"
  image_base_lifecycle_policy = null
}

module "records_bucket" {
  source = "../modules/s3-bucket"

  depends_on = [data.aws_caller_identity.current]

  # Creation age cannot identify records retired for 90 days (RD-02).
  name                = local.records_bucket_name
  versioning          = "Enabled"
  lifecycle_profile   = module.retention_readiness.records_lifecycle_profile
  policy              = jsonencode(local.records_bucket_policy)
  object_lock_enabled = false
  tags                = merge(local.tags, { Purpose = "records" })
}

# R-3 marks only individually verified versions, after 90 complete days
# from the retirement event. S3 then collects eligible versions asynchronously.
resource "aws_s3_bucket_lifecycle_configuration" "mature_historical_records" {
  count  = module.retention_readiness.records_lifecycle_profile == "D59-R3-v1" ? 1 : 0
  bucket = module.records_bucket.name

  dynamic "rule" {
    for_each = toset(["approvals", "evidence", "receipts"])
    content {
      id     = "hom-r3-mature-${rule.value}"
      status = "Enabled"
      filter {
        and {
          prefix = "v2/HOM/${rule.value}/"
          tags   = { factory-hom-retire = "r3-mature-v1" }
        }
      }
      expiration {
        days = 1
      }
      noncurrent_version_expiration {
        noncurrent_days = 1
      }
    }
  }

  lifecycle {
    prevent_destroy = true
  }

  depends_on = [module.records_bucket]
}

module "conformance_bucket" {
  source = "../modules/s3-bucket"

  depends_on = [data.aws_caller_identity.current]

  name                = local.conformance_bucket_name
  versioning          = "Enabled"
  lifecycle_profile   = "DISPOSABLE_1_DAY"
  policy              = jsonencode(local.conformance_bucket_policy)
  object_lock_enabled = false
  tags                = merge(local.tags, { Purpose = "conformance" })
}

module "conformance_unversioned_bucket" {
  source = "../modules/s3-bucket"

  depends_on = [data.aws_caller_identity.current]

  name                = local.conformance_unversioned_bucket_name
  versioning          = "NeverEnabled"
  lifecycle_profile   = "DISPOSABLE_1_DAY"
  policy              = jsonencode(local.conformance_unversioned_bucket_policy)
  object_lock_enabled = false
  tags                = merge(local.tags, { Purpose = "conformance-unversioned" })
}

module "image_base_repository" {
  source   = "../modules/ecr-repository"
  for_each = toset(local.artifacts)

  depends_on = [data.aws_caller_identity.current]

  name             = "image-base-${each.key}"
  lifecycle_policy = module.retention_readiness.image_base_lifecycle_policy
  encryption_type  = "AES256"
  kms_key_id       = null
  tags             = merge(local.tags, { Purpose = "image-base", Artifact = each.key })
}

module "conformance_repository" {
  source = "../modules/ecr-repository"

  depends_on = [data.aws_caller_identity.current]

  name             = local.conformance_repository_name
  lifecycle_policy = file("${path.module}/policies/ecr-lifecycle-conformance.json")
  encryption_type  = "AES256"
  kms_key_id       = null
  tags             = merge(local.tags, { Purpose = "conformance" })
}
