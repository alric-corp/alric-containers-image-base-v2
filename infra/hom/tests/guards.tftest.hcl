mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "248908662184"
    }
  }
}

variables {
  records_retention_readiness    = "PENDING"
  image_base_lifecycle_readiness = "PENDING"
}

run "targeted_bucket_plan_cannot_bypass_pending_rd02" {
  command = plan
  plan_options {
    target = [module.records_bucket.aws_s3_bucket.this]
  }
  variables {
    records_retention_readiness = "PENDING"
  }
  expect_failures = [data.aws_caller_identity.current]
}

run "targeted_repository_plan_cannot_bypass_pending_rd06" {
  command = plan
  plan_options {
    target = [module.conformance_repository.aws_ecr_repository.this]
  }
  variables {
    image_base_lifecycle_readiness = "PENDING"
  }
  expect_failures = [data.aws_caller_identity.current]
}
