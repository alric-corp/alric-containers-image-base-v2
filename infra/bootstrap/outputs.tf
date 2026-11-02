output "state_bucket" {
  description = "Name and ARN of the Terraform state bucket (CL-10 section 3.4)."
  value = {
    name = module.state_bucket.name
    arn  = module.state_bucket.arn
  }
}
