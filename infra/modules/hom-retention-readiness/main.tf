variable "records_retention_ready" {
  type = bool
}

variable "image_base_lifecycle_ready" {
  type = bool
}

output "records_retention_ready" {
  value = var.records_retention_ready
}

output "image_base_lifecycle_ready" {
  value = var.image_base_lifecycle_ready
}

# The deployed profile is part of the reviewed foundation. A change also needs
# the bucket-policy decision and a ratified inventory for the lifecycle resource.
output "records_lifecycle_profile" {
  value = "NONE"
}
