# HOM root (CL-10 HOM extension): its state is isolated, the operator role and OIDC
# provider are external, and no IAM resource is created or imported here.
data "aws_caller_identity" "current" {
  lifecycle {
    postcondition {
      condition     = self.account_id == local.account_id
      error_message = "The credentials do not belong to the HOM account 248908662184."
    }
    postcondition {
      condition     = var.object_lock_decision != "PENDING" && var.ecr_encryption_decision != "PENDING"
      error_message = "RD-07 and RD-08 must be decided by the owner before a HOM apply or plan is used."
    }
    postcondition {
      condition     = var.ecr_encryption_decision != "KMS" || var.ecr_kms_key_id != null
      error_message = "RD-08 KMS requires an owner-approved ecr_kms_key_id."
    }
  }
}

module "records_bucket" {
  source = "../modules/s3-bucket"

  depends_on = [data.aws_caller_identity.current]

  name                = local.records_bucket_name
  versioning          = "Enabled"
  lifecycle_profile   = "NONE"
  policy              = jsonencode(local.records_bucket_policy)
  object_lock_enabled = local.object_lock_enabled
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
  encryption_type  = local.approved_ecr_encryption
  kms_key_id       = var.ecr_kms_key_id
  tags             = merge(local.tags, { Purpose = "image-base", Artifact = each.key })
}

module "conformance_repository" {
  source = "../modules/ecr-repository"

  depends_on = [data.aws_caller_identity.current]

  name             = local.conformance_repository_name
  lifecycle_policy = file("${path.module}/policies/ecr-lifecycle-conformance.json")
  encryption_type  = local.approved_ecr_encryption
  kms_key_id       = var.ecr_kms_key_id
  tags             = merge(local.tags, { Purpose = "conformance" })
}
