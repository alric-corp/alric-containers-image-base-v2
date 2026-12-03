# The initial foundation creates registries and durable records before retention
# has operational evidence. Its caller fixes these inputs in reviewed source.
variable "records_retention_ready" {
  type     = bool
  nullable = false
}

variable "image_base_lifecycle_ready" {
  type     = bool
  nullable = false
}

variable "records_lifecycle_profile" {
  type     = string
  nullable = false
}

variable "image_base_lifecycle_policy" {
  type = string
}

output "records_lifecycle_profile" {
  value = var.records_lifecycle_profile

  precondition {
    condition     = !var.records_retention_ready && var.records_lifecycle_profile == "NONE"
    error_message = "RD-02 must be closed and no records lifecycle may be installed in the initial foundation."
  }
}

output "image_base_lifecycle_policy" {
  value = var.image_base_lifecycle_policy

  precondition {
    condition     = !var.image_base_lifecycle_ready && var.image_base_lifecycle_policy == null
    error_message = "RD-06 must be closed and no image-base lifecycle may be installed in the initial foundation."
  }
}

# The deployed profile is part of the reviewed foundation. A change also needs
# the bucket-policy decision and a ratified inventory for the lifecycle resource.
output "records_lifecycle_profile" {
  value = "NONE"
}
