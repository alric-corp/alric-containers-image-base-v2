# HOM root (CL-10 HOM extension): its state is isolated, the operator role and OIDC
# provider are external, and no IAM resource is created or imported here.
data "aws_caller_identity" "current" {
  lifecycle {
    postcondition {
      condition     = self.account_id == local.account_id
      error_message = "The credentials do not belong to the HOM account 248908662184."
    }
    postcondition {
      condition     = module.retention_readiness.records_retention_ready
      error_message = "RD-02 retention must be safe before planning or applying HOM."
    }
    postcondition {
      condition     = module.retention_readiness.image_base_lifecycle_ready
      error_message = "RD-06 release retention must be safe before planning or applying HOM."
    }
  }
}

module "retention_readiness" {
  source = "../modules/hom-retention-readiness"

  records_retention_ready    = false
  image_base_lifecycle_ready = false
}

module "records_bucket" {
  source = "../modules/s3-bucket"

  depends_on = [data.aws_caller_identity.current]

  # Creation age cannot identify records retired for 90 days (RD-02).
  name                = local.records_bucket_name
  versioning          = "Enabled"
  lifecycle_profile   = "NONE"
  policy              = jsonencode(local.records_bucket_policy)
  object_lock_enabled = false
  tags                = merge(local.tags, { Purpose = "records" })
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
  lifecycle_policy = file("${path.module}/policies/ecr-lifecycle-image-base.json")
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
