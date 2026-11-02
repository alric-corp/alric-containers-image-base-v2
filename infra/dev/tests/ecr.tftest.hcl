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

# TF-E1
run "repositories_match_the_contract" {
  command = plan

  assert {
    condition = (
      length(module.image_base_repository) == 16 &&
      toset(keys(module.image_base_repository)) == toset(jsondecode(file("${path.module}/../catalog/artifacts.json")))
    )
    error_message = "One image-base repository per artifact of infra/catalog/artifacts.json, sixteen in total."
  }

  assert {
    condition = (
      alltrue([for artifact, repository in module.image_base_repository : repository.name == "image-base-${artifact}"]) &&
      module.conformance_repository.name == "distroless-v2-conformance"
    )
    error_message = "Repository names are image-base-<artifact> and distroless-v2-conformance."
  }

  assert {
    condition = alltrue([
      for repository in concat(values(module.image_base_repository), [module.conformance_repository]) : (
        repository.settings.image_tag_mutability == "IMMUTABLE_WITH_EXCLUSION" &&
        jsonencode(repository.settings.exclusion_filters) == jsonencode([{ filter = "stable", filter_type = "WILDCARD" }]) &&
        jsonencode(repository.settings.encryption_types) == jsonencode(["AES256"]) &&
        repository.settings.scan_on_push == true &&
        repository.settings.force_delete == false &&
        repository.settings.lifecycle_repository == repository.name
      )
    ])
    error_message = "All 17 repositories: immutable tags except exactly stable, AES256, scan on push, no force delete, lifecycle on the same repository."
  }

  assert {
    condition = alltrue([
      for repository in values(module.image_base_repository) :
      jsondecode(repository.settings.lifecycle_policy) == jsondecode(file("${path.module}/policies/ecr-lifecycle-image-base.json"))
    ])
    error_message = "Every image-base repository has the image-base lifecycle policy (CL-10 section 10.4)."
  }

  assert {
    condition     = jsondecode(module.conformance_repository.settings.lifecycle_policy) == jsondecode(file("${path.module}/policies/ecr-lifecycle-conformance.json"))
    error_message = "The conformance repository has the disposable lifecycle policy (CL-10 section 10.5)."
  }

  assert {
    condition = alltrue(flatten([
      for repository in values(module.image_base_repository) : [
        for rule in jsondecode(repository.settings.lifecycle_policy).rules :
        rule.selection.tagStatus == "tagged"
      ]
    ]))
    error_message = "No untagged or any rule in an image-base lifecycle: index children and referrers carry no tag (CL-10 section 10.4)."
  }

  assert {
    condition = alltrue([
      for artifact, repository in module.image_base_repository :
      repository.settings.tags == tomap({
        ManagedBy   = "Terraform"
        Repository  = "alric-corp/alric-containers-image-base-v2"
        Root        = "infra/dev"
        Environment = "DEV"
        Purpose     = "image-base"
        Artifact    = artifact
      })
    ])
    error_message = "Each image-base repository carries the base tags, Purpose image-base and its Artifact."
  }

  assert {
    condition = module.conformance_repository.settings.tags == tomap({
      ManagedBy   = "Terraform"
      Repository  = "alric-corp/alric-containers-image-base-v2"
      Root        = "infra/dev"
      Environment = "DEV"
      Purpose     = "conformance"
    })
    error_message = "The conformance repository carries the base tags and Purpose conformance, without Artifact."
  }
}

# TF-E2
run "repository_module_refuses_an_invalid_name" {
  command = plan

  module {
    source = "../modules/ecr-repository"
  }

  variables {
    name             = "Image_Base"
    lifecycle_policy = "{\"rules\": []}"
    tags             = {}
  }

  expect_failures = [var.name]
}
