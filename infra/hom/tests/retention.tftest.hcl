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

run "hom_plan_stays_blocked_until_safe_retention_is_ready" {
  command         = plan
  expect_failures = [data.aws_caller_identity.current]
}
