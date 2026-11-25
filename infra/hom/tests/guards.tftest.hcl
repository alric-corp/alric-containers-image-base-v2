mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "248908662184"
    }
  }
}

run "targeted_bucket_plan_cannot_bypass_pending_rd02" {
  command = plan

  override_module {
    target = module.retention_readiness
    outputs = {
      records_retention_ready    = false
      image_base_lifecycle_ready = true
    }
  }

  plan_options {
    target = [module.records_bucket.aws_s3_bucket.this]
  }

  expect_failures = [data.aws_caller_identity.current]
}

run "targeted_repository_plan_cannot_bypass_pending_rd06" {
  command = plan

  override_module {
    target = module.retention_readiness
    outputs = {
      records_retention_ready    = true
      image_base_lifecycle_ready = false
    }
  }

  plan_options {
    target = [module.conformance_repository.aws_ecr_repository.this]
  }

  expect_failures = [data.aws_caller_identity.current]
}

run "retention_ready_does_not_allow_the_dev_account" {
  command = plan

  override_module {
    target = module.retention_readiness
    outputs = {
      records_retention_ready    = true
      image_base_lifecycle_ready = true
    }
  }

  override_data {
    target = data.aws_caller_identity.current
    values = {
      account_id = "712107929769"
    }
  }

  expect_failures = [data.aws_caller_identity.current]
}
