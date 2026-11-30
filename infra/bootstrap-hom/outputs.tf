output "state_bucket" {
  description = "Name and ARN of the HOM Terraform state bucket."
  value = {
    name = module.state_bucket.name
    arn  = module.state_bucket.arn
  }
}
