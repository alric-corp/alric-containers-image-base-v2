# Offline only: the AWS provider is mocked and every run is a plan (CL-10 section 7.2).
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "712107929769"
    }
  }
}

# TF-B1
run "state_bucket_matches_the_contract" {
  command = plan

  assert {
    condition = (
      module.state_bucket.name == "712107929769-distroless-v2-tfstate" &&
      module.state_bucket.arn == "arn:aws:s3:::712107929769-distroless-v2-tfstate" &&
      output.state_bucket.name == "712107929769-distroless-v2-tfstate" &&
      output.state_bucket.arn == "arn:aws:s3:::712107929769-distroless-v2-tfstate"
    )
    error_message = "The state bucket has the D-A4 name and its ARN, in the module and in the root output."
  }

  assert {
    condition     = module.state_bucket.settings.control_buckets == toset(["712107929769-distroless-v2-tfstate"])
    error_message = "Every control targets the state bucket."
  }

  assert {
    condition = (
      module.state_bucket.settings.force_destroy == false &&
      module.state_bucket.settings.object_lock_enabled == false
    )
    error_message = "No force destroy and no Object Lock on the state bucket."
  }

  assert {
    condition     = module.state_bucket.settings.versioning_status == "Enabled"
    error_message = "The state bucket is versioned."
  }

  assert {
    condition = jsonencode(module.state_bucket.settings.public_access_block) == jsonencode({
      block_public_acls       = true
      block_public_policy     = true
      ignore_public_acls      = true
      restrict_public_buckets = true
    })
    error_message = "The four public access blocks are on."
  }

  assert {
    condition     = module.state_bucket.settings.object_ownership == "BucketOwnerEnforced"
    error_message = "ACLs are disabled by BucketOwnerEnforced."
  }

  assert {
    condition = jsonencode(module.state_bucket.settings.encryption) == jsonencode({
      blocked_encryption_types = ["SSE-C"]
      bucket_key_enabled       = false
      sse_algorithm            = "AES256"
    })
    error_message = "SSE-S3 (AES256) without bucket key, and SSE-C blocked."
  }

  assert {
    condition     = jsondecode(module.state_bucket.settings.policy) == jsondecode(file("${path.module}/tests/expected/state-bucket-policy.json"))
    error_message = "The state bucket policy is exactly the fixture of CL-10 section 4.2."
  }

  assert {
    condition     = length(module.state_bucket.settings.lifecycle_rules) == 0
    error_message = "No lifecycle rule on the state bucket."
  }

  assert {
    condition = module.state_bucket.settings.tags == tomap({
      ManagedBy   = "Terraform"
      Repository  = "alric-corp/alric-containers-image-base-v2"
      Root        = "infra/bootstrap"
      Environment = "DEV"
      Purpose     = "terraform-state"
    })
    error_message = "The state bucket carries exactly the base tags of the bootstrap root and its Purpose."
  }
}

# TF-B2
run "refuses_another_account" {
  command = plan

  override_data {
    target = data.aws_caller_identity.current
    values = {
      account_id = "248908662184"
    }
  }

  expect_failures = [data.aws_caller_identity.current]
}
