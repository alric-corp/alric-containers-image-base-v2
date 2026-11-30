mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "248908662184"
    }
  }
}

run "hom_state_bucket_is_isolated_and_protected" {
  command = plan

  assert {
    condition = (
      module.state_bucket.name == "248908662184-distroless-v2-tfstate" &&
      module.state_bucket.arn == "arn:aws:s3:::248908662184-distroless-v2-tfstate"
    )
    error_message = "The bootstrap root creates only the isolated HOM state bucket."
  }

  assert {
    condition = (
      module.state_bucket.settings.force_destroy == false &&
      module.state_bucket.settings.object_lock_enabled == false &&
      module.state_bucket.settings.versioning_status == "Enabled" &&
      module.state_bucket.settings.object_ownership == "BucketOwnerEnforced" &&
      module.state_bucket.settings.encryption.sse_algorithm == "AES256" &&
      jsonencode(module.state_bucket.settings.encryption.blocked_encryption_types) == jsonencode(["SSE-C"]) &&
      module.state_bucket.settings.lifecycle_rules == []
    )
    error_message = "HOM state uses versioned, protected SSE-S3 with no lifecycle or Object Lock."
  }

  assert {
    condition = (
      jsondecode(module.state_bucket.settings.policy) ==
      jsondecode(file("${path.module}/tests/expected/state-bucket-policy.json"))
    )
    error_message = "The state-bucket policy matches the reviewed HOM bootstrap fixture."
  }
}
