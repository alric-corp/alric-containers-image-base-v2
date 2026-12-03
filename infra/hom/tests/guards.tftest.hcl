mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "712107929769"
    }
  }
}

run "initial_foundation_refuses_the_dev_account" {
  command         = plan
  expect_failures = [data.aws_caller_identity.current]
}

# Pass deliberately invalid choices to the same module that supplies the root's
# resource arguments. The production root has no variables to open either gate.
run "refuse_open_rd02" {
  command = plan
  module {
    source = "../modules/hom-retention-readiness"
  }
  variables {
    records_retention_ready     = true
    image_base_lifecycle_ready  = false
    records_lifecycle_profile   = "NONE"
    image_base_lifecycle_policy = null
  }
  expect_failures = [output.records_lifecycle_profile]
}

run "refuse_open_rd06" {
  command = plan
  module {
    source = "../modules/hom-retention-readiness"
  }
  variables {
    records_retention_ready     = false
    image_base_lifecycle_ready  = true
    records_lifecycle_profile   = "NONE"
    image_base_lifecycle_policy = null
  }
  expect_failures = [output.image_base_lifecycle_policy]
}

run "refuse_record_expiry_with_closed_gates" {
  command = plan
  module {
    source = "../modules/hom-retention-readiness"
  }
  variables {
    records_retention_ready     = false
    image_base_lifecycle_ready  = false
    records_lifecycle_profile   = "DISPOSABLE_1_DAY"
    image_base_lifecycle_policy = null
  }
  expect_failures = [output.records_lifecycle_profile]
}

run "refuse_image_retirement_with_closed_gates" {
  command = plan
  module {
    source = "../modules/hom-retention-readiness"
  }
  variables {
    records_retention_ready     = false
    image_base_lifecycle_ready  = false
    records_lifecycle_profile   = "NONE"
    image_base_lifecycle_policy = file("policies/ecr-lifecycle-image-base.json")
  }
  expect_failures = [output.image_base_lifecycle_policy]
}
