mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "248908662184"
    }
  }
}

variables {
  records_retention_decision    = "NO_EXPIRATION"
  image_base_lifecycle_decision = "NONE"
  object_lock_decision          = "DISABLED"
}

run "accepts_the_hom_account" {
  command = plan

  assert {
    condition     = data.aws_caller_identity.current.account_id == "248908662184"
    error_message = "The mocked identity is the HOM account."
  }
}

run "refuses_the_dev_account" {
  command = plan

  override_data {
    target = data.aws_caller_identity.current
    values = {
      account_id = "712107929769"
    }
  }

  expect_failures = [data.aws_caller_identity.current]
}

run "pending_rds_are_explicit" {
  command = plan
  variables {
    records_retention_decision    = "PENDING"
    image_base_lifecycle_decision = "PENDING"
    object_lock_decision          = "PENDING"
  }
  expect_failures = [data.aws_caller_identity.current]
}

run "targeted_bucket_plan_cannot_bypass_pending_rd02" {
  command = plan
  plan_options {
    target = [module.records_bucket.aws_s3_bucket.this]
  }
  variables {
    records_retention_decision = "PENDING"
  }
  expect_failures = [data.aws_caller_identity.current]
}

run "targeted_repository_plan_cannot_bypass_pending_rd06" {
  command = plan
  plan_options {
    target = [module.conformance_repository.aws_ecr_repository.this]
  }
  variables {
    image_base_lifecycle_decision = "PENDING"
  }
  expect_failures = [data.aws_caller_identity.current]
}

run "targeted_bucket_plan_cannot_bypass_pending_rd07" {
  command = plan
  plan_options {
    target = [module.records_bucket.aws_s3_bucket.this]
  }
  variables {
    object_lock_decision = "PENDING"
  }
  expect_failures = [data.aws_caller_identity.current]
}
