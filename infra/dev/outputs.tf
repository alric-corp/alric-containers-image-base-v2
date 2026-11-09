# The names that the composition (CL-09) and KI-08 (CL-11) use (CL-10 section 3.4).
output "buckets" {
  description = "Names of the records bucket and of the two conformance buckets."
  value = {
    records                 = module.records_bucket.name
    conformance             = module.conformance_bucket.name
    conformance_unversioned = module.conformance_unversioned_bucket.name
  }
}

output "repositories" {
  description = "Repository name per catalog artifact, and the conformance repository."
  value = {
    image_base  = { for artifact, repository in module.image_base_repository : artifact => repository.name }
    conformance = module.conformance_repository.name
  }
}
