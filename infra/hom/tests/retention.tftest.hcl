mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "248908662184"
    }
  }
}

run "initial_foundation_preserves_originals_and_images" {
  command = plan

  assert {
    condition = (
      length(module.records_bucket.settings.lifecycle_rules) == 0 &&
      length(module.image_base_repository) == 24 &&
      alltrue([for repository in values(module.image_base_repository) :
        repository.settings.lifecycle_policy == null && repository.settings.lifecycle_repository == null
      ])
    )
    error_message = "The complete initial foundation must have no records or image-base lifecycle."
  }
}

run "readiness_with_default_profile_keeps_records_unselected" {
  command = plan
  override_module {
    target = module.retention_readiness
    outputs = {
      records_retention_ready    = true
      image_base_lifecycle_ready = true
      records_lifecycle_profile  = "NONE"
    }
  }
  assert {
    condition     = length(aws_s3_bucket_lifecycle_configuration.mature_historical_records) == 0
    error_message = "The default configuration must preserve historical objects."
  }
}

run "mature_historical_records_need_the_exact_prefix_and_tag" {
  command = plan
  override_module {
    target = module.retention_readiness
    outputs = {
      records_retention_ready    = true
      image_base_lifecycle_ready = true
      records_lifecycle_profile  = "D59-R3-v1"
    }
  }
  assert {
    condition = (
      length(aws_s3_bucket_lifecycle_configuration.mature_historical_records) == 1 &&
      aws_s3_bucket_lifecycle_configuration.mature_historical_records[0].bucket == local.records_bucket_name &&
      toset([for r in aws_s3_bucket_lifecycle_configuration.mature_historical_records[0].rule : r.id]) ==
      toset(["hom-r3-mature-approvals", "hom-r3-mature-evidence", "hom-r3-mature-receipts"]) &&
      alltrue([for r in aws_s3_bucket_lifecycle_configuration.mature_historical_records[0].rule : (
        r.status == "Enabled" &&
        one(one(r.filter).and).prefix == "v2/HOM/${trimprefix(r.id, "hom-r3-mature-")}/" &&
        one(one(r.filter).and).tags == tomap({ "factory-hom-retire" = "r3-mature-v1" }) &&
        one(r.expiration).days == 1 && one(r.noncurrent_version_expiration).noncurrent_days == 1 &&
        length(r.transition) == 0 && length(r.noncurrent_version_transition) == 0 &&
        length(r.abort_incomplete_multipart_upload) == 0
      )])
    )
    error_message = "Only tagged versions in the three historical namespaces may be selected."
  }
}
