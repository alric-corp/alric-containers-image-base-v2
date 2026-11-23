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
      toset(keys(module.image_base_repository)) == toset(jsondecode(file("${path.module}/../../catalog/artifacts.json")))
    )
    error_message = "HOM has one image-base repository per catalog artifact."
  }

  assert {
    condition = alltrue([
      for repository in concat(values(module.image_base_repository), [module.conformance_repository]) : (
        repository.settings.image_tag_mutability == "IMMUTABLE_WITH_EXCLUSION" &&
        jsonencode(repository.settings.encryption_types) == jsonencode(["AES256"]) &&
        repository.settings.scan_on_push == true &&
        repository.settings.force_delete == false
      )
    ])
    error_message = "HOM repositories are private, AES256 when PENDING, scanned, and never force deleted."
  }

  assert {
    condition = (
      module.records_bucket.settings.object_lock_enabled == false &&
      module.records_bucket.settings.force_destroy == false &&
      module.conformance_bucket.settings.force_destroy == false &&
      module.conformance_unversioned_bucket.settings.force_destroy == false
    )
    error_message = "PENDING RD-07 does not enable Object Lock and all buckets disable force destroy."
  }

  assert {
    condition = alltrue([
      for bucket in [module.records_bucket, module.conformance_bucket, module.conformance_unversioned_bucket] :
      bucket.settings.object_ownership == "BucketOwnerEnforced"
    ])
    error_message = "HOM buckets enforce BucketOwnerEnforced."
  }

  assert {
    condition = jsonencode(output.buckets) == jsonencode({
      records                 = "248908662184-distroless-v2-records-hom"
      conformance             = "248908662184-distroless-v2-conformance-hom"
      conformance_unversioned = "248908662184-distroless-v2-conformance-unversioned-hom"
    })
    error_message = "HOM outputs name exactly the three buckets."
  }
}
