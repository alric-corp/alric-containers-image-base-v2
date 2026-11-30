output "buckets" {
  description = "Names of the records bucket and the two conformance buckets."
  value = {
    records                 = module.records_bucket.name
    conformance             = module.conformance_bucket.name
    conformance_unversioned = module.conformance_unversioned_bucket.name
  }
}

output "repositories" {
  description = "Repository name per catalog artifact and the conformance repository."
  value = {
    image_base  = { for artifact, repository in module.image_base_repository : artifact => repository.name }
    conformance = module.conformance_repository.name
  }
}

output "account" {
  description = "HOM AWS account identifier."
  value       = local.account_id
}

output "region" {
  description = "HOM AWS region."
  value       = local.region
}

output "records_bucket_arn" {
  description = "ARN of the HOM records bucket."
  value       = local.records_bucket_arn
}

output "repository_prefix" {
  description = "Prefix shared by the catalog image-base repositories."
  value       = "image-base-"
}

output "repository_arns" {
  description = "Repository ARN per catalog artifact."
  value = {
    for artifact in local.artifacts :
    artifact => "arn:aws:ecr:${local.region}:${local.account_id}:repository/image-base-${artifact}"
  }
}

output "lock_key" {
  description = "Mutable CAS promotion lock key in the HOM records bucket."
  value       = "v2/HOM/state/promotion-lock.json"
}

output "plans_prefix" {
  description = "Create-once evidence prefix for HOM copy plans."
  value       = "v2/HOM/evidence/copy-plans/"
}

output "policy_deny_sids" {
  description = "Ordered deny statement identifiers on the HOM records bucket."
  value       = [for statement in local.records_bucket_policy.Statement : statement.Sid]
}
