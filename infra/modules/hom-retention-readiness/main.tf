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
