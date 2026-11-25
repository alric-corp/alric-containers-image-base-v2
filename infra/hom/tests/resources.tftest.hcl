mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "248908662184"
    }
  }
}

override_module {
  target = module.retention_readiness
  outputs = {
    records_retention_ready    = true
    image_base_lifecycle_ready = true
  }
}

run "hom_resources_match_the_catalog" {
  command = plan

  assert {
    condition = (
      module.records_bucket.name == "248908662184-distroless-v2-records-hom" &&
      module.conformance_bucket.name == "248908662184-distroless-v2-conformance-hom" &&
      module.conformance_unversioned_bucket.name == "248908662184-distroless-v2-conformance-unversioned-hom"
    )
    error_message = "The HOM bucket names use the approved HOM account."
  }

  assert {
    condition = (
      length(module.image_base_repository) == 18 &&
      toset(keys(module.image_base_repository)) == toset(local.artifacts)
    )
    error_message = "HOM has one image-base repository per catalog artifact."
  }

  assert {
    condition = alltrue([
      for repository in concat(values(module.image_base_repository), [module.conformance_repository]) : (
        repository.settings.image_tag_mutability == "IMMUTABLE_WITH_EXCLUSION" &&
        jsonencode(repository.settings.encryption_types) == jsonencode(["AES256"]) &&
        jsonencode(repository.settings.encryption_kms_keys) == jsonencode([null]) &&
        repository.settings.scan_on_push == true &&
        repository.settings.force_delete == false
      )
    ])
    error_message = "All HOM repositories use AES256 with no KMS key, scan on push, and cannot be force deleted."
  }

  assert {
    condition = (
      alltrue([for repository in values(module.image_base_repository) :
        repository.settings.lifecycle_policy ==
        file("${path.module}/policies/ecr-lifecycle-image-base.json")
      ]) &&
      module.conformance_repository.settings.lifecycle_policy ==
      file("${path.module}/policies/ecr-lifecycle-conformance.json")
    )
    error_message = "Image-base expiry selects only promotion-ledger-retired manifests; conformance stays disposable."
  }

  assert {
    condition = (
      module.records_bucket.settings.object_lock_enabled == false &&
      module.records_bucket.settings.force_destroy == false &&
      module.conformance_bucket.settings.force_destroy == false &&
      module.conformance_unversioned_bucket.settings.force_destroy == false
    )
    error_message = "Object Lock is permanently disabled in HOM and all buckets disable force destroy."
  }

  assert {
    condition = alltrue([
      for bucket in [module.records_bucket, module.conformance_bucket, module.conformance_unversioned_bucket] :
      bucket.settings.object_ownership == "BucketOwnerEnforced"
    ])
    error_message = "HOM buckets enforce BucketOwnerEnforced."
  }

  assert {
    condition = alltrue([
      for bucket in [module.records_bucket, module.conformance_bucket, module.conformance_unversioned_bucket] : (
        jsonencode(bucket.settings.public_access_block) == jsonencode({
          block_public_acls       = true
          block_public_policy     = true
          ignore_public_acls      = true
          restrict_public_buckets = true
        }) &&
        bucket.settings.encryption.sse_algorithm == "AES256" &&
        jsonencode(bucket.settings.encryption.blocked_encryption_types) == jsonencode(["SSE-C"]) &&
        bucket.settings.force_destroy == false
      )
    ])
    error_message = "All HOM S3 buckets have public access blocked, SSE-S3 defaults, and SSE-C blocked."
  }

  assert {
    condition = (
      module.records_bucket.settings.versioning_status == "Enabled" &&
      module.conformance_bucket.settings.versioning_status == "Enabled" &&
      module.conformance_unversioned_bucket.settings.versioning_status == null &&
      length(module.records_bucket.settings.lifecycle_rules) == 6 &&
      length(module.conformance_bucket.settings.lifecycle_rules) == 2 &&
      length(module.conformance_unversioned_bucket.settings.lifecycle_rules) == 1
    )
    error_message = "Only signal-marked historical records receive a 90-day lifecycle; state and promotion-lock stay excluded."
  }

  assert {
    condition = (
      toset([for rule in module.records_bucket.settings.lifecycle_rules : rule.id]) == toset([
        "hom-retire-receipts",
        "hom-retire-evidence",
        "hom-retire-approvals",
        "hom-retire-markers-receipts",
        "hom-retire-markers-evidence",
        "hom-retire-markers-approvals"
      ])
    )
    error_message = "The records bucket has only the six named HOM retirement lifecycle rules."
  }

  assert {
    condition = alltrue([
      for prefix in ["receipts", "evidence", "approvals"] : (
        one([for rule in module.records_bucket.settings.lifecycle_rules
        : rule if rule.id == "hom-retire-${prefix}"]).status == "Enabled" &&
        one([for rule in module.records_bucket.settings.lifecycle_rules
        : rule if rule.id == "hom-retire-${prefix}"]).expiration_days == 90 &&
        one([for rule in module.records_bucket.settings.lifecycle_rules
        : rule if rule.id == "hom-retire-${prefix}"]).noncurrent_days == 90
      )
    ])
    error_message = "Signal-selected current and noncurrent records expire only after 90 days."
  }

  assert {
    condition = alltrue([
      for prefix in ["receipts", "evidence", "approvals"] : (
        one([for rule in module.records_bucket.settings.lifecycle_rules
        : rule if rule.id == "hom-retire-${prefix}"]).filter[0].conjunction[0].prefix ==
        "v2/HOM/${prefix}/" &&
        length(one([for rule in module.records_bucket.settings.lifecycle_rules
        : rule if rule.id == "hom-retire-${prefix}"]).filter[0].conjunction[0].tags) == 1 &&
        one([for rule in module.records_bucket.settings.lifecycle_rules
          : rule if rule.id == "hom-retire-${prefix}"]).filter[0].conjunction[0].tags[
          "factory-hom-retire"
        ] == "v1"
      )
    ])
    error_message = "Each historical prefix requires the exact factory-hom-retire=v1 tag."
  }

  assert {
    condition = alltrue([
      for prefix in ["receipts", "evidence", "approvals"] : (
        one([for rule in module.records_bucket.settings.lifecycle_rules
        : rule if rule.id == "hom-retire-markers-${prefix}"]).status == "Enabled" &&
        one([for rule in module.records_bucket.settings.lifecycle_rules
        : rule if rule.id == "hom-retire-markers-${prefix}"]).filter[0].prefix ==
        "v2/HOM/${prefix}/" &&
        one([for rule in module.records_bucket.settings.lifecycle_rules
        : rule if rule.id == "hom-retire-markers-${prefix}"]).expired_object_delete_marker == true
      )
    ])
    error_message = "Expired delete markers are cleaned only inside eligible historical HOM prefixes."
  }

  assert {
    condition = (
      jsondecode(module.records_bucket.settings.policy) ==
      jsondecode(file("${path.module}/tests/expected/records-bucket-policy.json")) &&
      jsondecode(module.conformance_bucket.settings.policy) ==
      jsondecode(file("${path.module}/tests/expected/conformance-bucket-policy.json")) &&
      jsondecode(module.conformance_unversioned_bucket.settings.policy) ==
      jsondecode(file("${path.module}/tests/expected/conformance-unversioned-bucket-policy.json"))
    )
    error_message = "All HOM S3 policies match their independent reviewed fixtures."
  }

  assert {
    condition = (
      module.records_bucket.settings.control_buckets == toset([
        module.records_bucket.name
      ]) &&
      module.conformance_bucket.settings.control_buckets == toset([
        module.conformance_bucket.name
      ]) &&
      module.conformance_unversioned_bucket.settings.control_buckets == toset([
        module.conformance_unversioned_bucket.name
      ])
    )
    error_message = "Every HOM bucket control applies to the intended bucket."
  }

  assert {
    condition = jsonencode(output.buckets) == jsonencode({
      records                 = "248908662184-distroless-v2-records-hom"
      conformance             = "248908662184-distroless-v2-conformance-hom"
      conformance_unversioned = "248908662184-distroless-v2-conformance-unversioned-hom"
    })
    error_message = "The HOM bucket output names exactly the three buckets."
  }

  assert {
    condition = (
      length(output.repositories.image_base) == 18 &&
      output.repositories.image_base["go1-25"] == "image-base-go1-25" &&
      output.repositories.conformance == "distroless-v2-conformance"
    )
    error_message = "The HOM repository output exposes all image-base repositories and conformance."
  }

  assert {
    condition = (
      output.account == "248908662184" &&
      output.region == "sa-east-1" &&
      output.records_bucket_arn == "arn:aws:s3:::248908662184-distroless-v2-records-hom" &&
      output.repository_prefix == "image-base-" &&
      output.lock_key == "v2/HOM/state/promotion-lock.json" &&
      output.plans_prefix == "v2/HOM/evidence/copy-plans/" &&
      length(output.repository_arns) == 18 &&
      output.repository_arns["go1-25"] == "arn:aws:ecr:sa-east-1:248908662184:repository/image-base-go1-25" &&
      output.policy_deny_sids == [
        "DenyInsecureTransport",
        "DenyUnconditionalRecordWrite",
        "DenyRecordWriteWithOtherCondition",
        "DenyUnconditionalPromotionLockWrite",
        "DenyPromotionLockWriteWithOtherCondition",
        "DenyRecordDeletion",
        "DenyVersioningChange",
        "DenyLifecycleConfiguration"
      ]
    )
    error_message = "The HOM outputs expose the complete deterministic #42 foundation interface."
  }
}

run "hom_refuses_the_dev_account" {
  command = plan

  override_data {
    target = data.aws_caller_identity.current
    values = {
      account_id = "712107929769"
    }
  }

  expect_failures = [data.aws_caller_identity.current]
}
