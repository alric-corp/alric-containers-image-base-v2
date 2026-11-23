mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "248908662184"
    }
  }
}

variables {
  object_lock_decision     = "PENDING"
  ecr_encryption_decision = "PENDING"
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

  assert {
    condition     = var.object_lock_decision == "PENDING" && var.ecr_encryption_decision == "PENDING"
    error_message = "RD-07 and RD-08 remain PENDING until owner decisions."
  }
}
