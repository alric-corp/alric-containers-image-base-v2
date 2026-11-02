# Offline only: the AWS provider is mocked and every run is a plan (CL-10 section 7.2).
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "712107929769"
    }
  }
}

# Fictitious principal: never a real identity (CL-10 section 7.2).
variables {
  trusted_principal_arns = {
    conformance = ["arn:aws:iam::712107929769:user/test-kiro-agent"]
  }
}

# TF-S1
run "buckets_match_the_contract" {
  command = plan

  assert {
    condition = (
      module.records_bucket.name == "712107929769-distroless-v2-records-dev" &&
      module.conformance_bucket.name == "712107929769-distroless-v2-conformance-dev" &&
      module.conformance_unversioned_bucket.name == "712107929769-distroless-v2-conformance-unversioned-dev"
    )
    error_message = "The three DEV buckets have the D-A4 names."
  }

  assert {
    condition = (
      module.records_bucket.settings.control_buckets == toset(["712107929769-distroless-v2-records-dev"]) &&
      module.conformance_bucket.settings.control_buckets == toset(["712107929769-distroless-v2-conformance-dev"]) &&
      module.conformance_unversioned_bucket.settings.control_buckets == toset(["712107929769-distroless-v2-conformance-unversioned-dev"])
    )
    error_message = "Every control of a bucket targets that bucket."
  }

  assert {
    condition = alltrue([
      for bucket in [module.records_bucket, module.conformance_bucket, module.conformance_unversioned_bucket] : (
        bucket.settings.force_destroy == false &&
        bucket.settings.object_lock_enabled == false &&
        bucket.settings.object_ownership == "BucketOwnerEnforced" &&
        jsonencode(bucket.settings.public_access_block) == jsonencode({
          block_public_acls       = true
          block_public_policy     = true
          ignore_public_acls      = true
          restrict_public_buckets = true
        }) &&
        jsonencode(bucket.settings.encryption) == jsonencode({
          blocked_encryption_types = ["SSE-C"]
          bucket_key_enabled       = false
          sse_algorithm            = "AES256"
        })
      )
    ])
    error_message = "No force destroy, no Object Lock, ACLs disabled, four public access blocks, SSE-S3 with SSE-C blocked."
  }

  assert {
    condition = (
      module.records_bucket.settings.versioning_status == "Enabled" &&
      module.conformance_bucket.settings.versioning_status == "Enabled" &&
      module.conformance_unversioned_bucket.settings.versioning_status == null
    )
    error_message = "Records and conformance are versioned; the unversioned bucket never gets a versioning configuration."
  }

  assert {
    condition     = jsondecode(module.records_bucket.settings.policy) == jsondecode(file("${path.module}/tests/expected/records-bucket-policy.json"))
    error_message = "The records bucket policy is exactly the fixture of CL-10 section 4.3."
  }

  assert {
    condition     = jsondecode(module.conformance_bucket.settings.policy) == jsondecode(file("${path.module}/tests/expected/conformance-bucket-policy.json"))
    error_message = "The conformance bucket policy is exactly the fixture of CL-10 section 4.4."
  }

  assert {
    condition     = jsondecode(module.conformance_unversioned_bucket.settings.policy) == jsondecode(file("${path.module}/tests/expected/conformance-unversioned-bucket-policy.json"))
    error_message = "The unversioned conformance bucket policy is exactly the fixture of CL-10 section 4.4."
  }

  assert {
    condition     = length(module.records_bucket.settings.lifecycle_rules) == 0
    error_message = "No lifecycle rule ever applies to the records bucket (D-A5)."
  }

  # Rules A and B of CL-10 section 3.3 on the versioned conformance bucket.
  assert {
    condition = (
      length(module.conformance_bucket.settings.lifecycle_rules) == 2 &&
      module.conformance_bucket.settings.lifecycle_rules[0].id == "expire-after-1-day" &&
      module.conformance_bucket.settings.lifecycle_rules[0].status == "Enabled" &&
      module.conformance_bucket.settings.lifecycle_rules[0].filters == 1 &&
      module.conformance_bucket.settings.lifecycle_rules[0].expiration_days == 1 &&
      module.conformance_bucket.settings.lifecycle_rules[0].noncurrent_days == 1 &&
      module.conformance_bucket.settings.lifecycle_rules[0].abort_incomplete_upload_days == 1 &&
      module.conformance_bucket.settings.lifecycle_rules[0].transitions == 0 &&
      module.conformance_bucket.settings.lifecycle_rules[1].id == "remove-expired-delete-markers" &&
      module.conformance_bucket.settings.lifecycle_rules[1].status == "Enabled" &&
      module.conformance_bucket.settings.lifecycle_rules[1].filters == 1 &&
      module.conformance_bucket.settings.lifecycle_rules[1].expired_object_delete_marker == true &&
      module.conformance_bucket.settings.lifecycle_rules[1].noncurrent_days == null &&
      module.conformance_bucket.settings.lifecycle_rules[1].abort_incomplete_upload_days == null &&
      module.conformance_bucket.settings.lifecycle_rules[1].transitions == 0
    )
    error_message = "The versioned conformance bucket has exactly rules A and B (CL-10 section 3.3)."
  }

  # Rule A' on the never-versioned conformance bucket.
  assert {
    condition = (
      length(module.conformance_unversioned_bucket.settings.lifecycle_rules) == 1 &&
      module.conformance_unversioned_bucket.settings.lifecycle_rules[0].id == "expire-after-1-day" &&
      module.conformance_unversioned_bucket.settings.lifecycle_rules[0].status == "Enabled" &&
      module.conformance_unversioned_bucket.settings.lifecycle_rules[0].filters == 1 &&
      module.conformance_unversioned_bucket.settings.lifecycle_rules[0].expiration_days == 1 &&
      module.conformance_unversioned_bucket.settings.lifecycle_rules[0].noncurrent_days == null &&
      module.conformance_unversioned_bucket.settings.lifecycle_rules[0].abort_incomplete_upload_days == 1 &&
      module.conformance_unversioned_bucket.settings.lifecycle_rules[0].transitions == 0
    )
    error_message = "The unversioned conformance bucket has exactly rule A' (CL-10 section 3.3)."
  }

  assert {
    condition = (
      module.records_bucket.settings.tags == tomap({
        ManagedBy   = "Terraform"
        Repository  = "alric-corp/alric-containers-image-base-v2"
        Root        = "infra/dev"
        Environment = "DEV"
        Purpose     = "records"
      }) &&
      module.conformance_bucket.settings.tags == tomap({
        ManagedBy   = "Terraform"
        Repository  = "alric-corp/alric-containers-image-base-v2"
        Root        = "infra/dev"
        Environment = "DEV"
        Purpose     = "conformance"
      }) &&
      module.conformance_unversioned_bucket.settings.tags == tomap({
        ManagedBy   = "Terraform"
        Repository  = "alric-corp/alric-containers-image-base-v2"
        Root        = "infra/dev"
        Environment = "DEV"
        Purpose     = "conformance-unversioned"
      })
    )
    error_message = "Each bucket carries exactly the base tags of the DEV root and its Purpose."
  }
}

# TF-S2
run "bucket_module_refuses_a_policy_without_tls_first" {
  command = plan

  module {
    source = "../modules/s3-bucket"
  }

  variables {
    name              = "712107929769-distroless-v2-records-dev"
    versioning        = "Enabled"
    lifecycle_profile = "NONE"
    tags              = {}
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [
        { Sid = "DenyRecordDeletion", Effect = "Deny", Principal = "*", Action = ["s3:DeleteObject"], Resource = ["arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/*"] },
        { Sid = "DenyInsecureTransport", Effect = "Deny", Principal = "*", Action = ["s3:*"], Resource = ["arn:aws:s3:::712107929769-distroless-v2-records-dev"], Condition = { Bool = { "aws:SecureTransport" = "false" } } },
      ]
    })
  }

  expect_failures = [var.policy]
}

# TF-S3
run "bucket_module_refuses_other_versioning_states" {
  command = plan

  module {
    source = "../modules/s3-bucket"
  }

  variables {
    name              = "712107929769-distroless-v2-records-dev"
    versioning        = "Suspended"
    lifecycle_profile = "NONE"
    tags              = {}
    policy = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Sid = "DenyInsecureTransport", Effect = "Deny", Principal = "*", Action = ["s3:*"], Resource = ["arn:aws:s3:::712107929769-distroless-v2-records-dev"], Condition = { Bool = { "aws:SecureTransport" = "false" } } }]
    })
  }

  expect_failures = [var.versioning]
}
