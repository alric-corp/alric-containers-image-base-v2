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
      length(aws_s3_bucket_lifecycle_configuration.mature_historical_records) == 0 &&
      length(module.image_base_repository) == 24 &&
      alltrue([for repository in values(module.image_base_repository) :
        repository.settings.lifecycle_policy == null && repository.settings.lifecycle_repository == null
      ])
    )
    error_message = "The complete initial foundation must have no records or image-base lifecycle."
  }
}

run "refuse_r3_activation_in_the_foundation" {
  command = plan
  module {
    source = "../modules/hom-retention-readiness"
  }
  variables {
    records_retention_ready     = true
    image_base_lifecycle_ready  = false
    records_lifecycle_profile   = "D59-R3-v1"
    image_base_lifecycle_policy = null
  }
  expect_failures = [output.records_lifecycle_profile]
}
