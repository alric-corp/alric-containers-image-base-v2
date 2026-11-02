# DEV root (CL-10 section 3.3): the records bucket, two conformance buckets, one
# image-base repository per catalog artifact, the conformance repository and the
# managed conformance role. Repositories are created empty; no object is written.
data "aws_caller_identity" "current" {
  lifecycle {
    postcondition {
      condition     = self.account_id == local.account_id
      error_message = "The credentials do not belong to the DEV account 712107929769."
    }
  }
}

module "records_bucket" {
  source = "../modules/s3-bucket"

  name              = local.records_bucket_name
  versioning        = "Enabled"
  lifecycle_profile = "NONE"
  policy            = jsonencode(local.records_bucket_policy)
  tags              = merge(local.tags, { Purpose = "records" })
}

module "conformance_bucket" {
  source = "../modules/s3-bucket"

  name              = local.conformance_bucket_name
  versioning        = "Enabled"
  lifecycle_profile = "DISPOSABLE_1_DAY"
  policy            = jsonencode(local.conformance_bucket_policy)
  tags              = merge(local.tags, { Purpose = "conformance" })
}

module "conformance_unversioned_bucket" {
  source = "../modules/s3-bucket"

  name              = local.conformance_unversioned_bucket_name
  versioning        = "NeverEnabled"
  lifecycle_profile = "DISPOSABLE_1_DAY"
  policy            = jsonencode(local.conformance_unversioned_bucket_policy)
  tags              = merge(local.tags, { Purpose = "conformance-unversioned" })
}

module "image_base_repository" {
  source   = "../modules/ecr-repository"
  for_each = toset(local.artifacts)

  name             = "image-base-${each.key}"
  lifecycle_policy = file("${path.module}/policies/ecr-lifecycle-image-base.json")
  tags             = merge(local.tags, { Purpose = "image-base", Artifact = each.key })
}

module "conformance_repository" {
  source = "../modules/ecr-repository"

  name             = local.conformance_repository_name
  lifecycle_policy = file("${path.module}/policies/ecr-lifecycle-conformance.json")
  tags             = merge(local.tags, { Purpose = "conformance" })
}

module "conformance_role" {
  source = "../modules/iam-role"

  name               = local.conformance_role_name
  description        = "Conformance tests of the V2 S3 and ECR adapters in DEV (CL-10 section 4.8)."
  assume_role_policy = jsonencode(local.conformance_trust_policy)
  permission_policy  = jsonencode(local.conformance_permission_policy)
  tags               = merge(local.tags, { Purpose = "conformance" })
}
