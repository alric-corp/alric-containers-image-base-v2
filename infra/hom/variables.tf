variable "records_retention_decision" {
  description = "RD-02: PENDING or NO_EXPIRATION."
  type        = string
  default     = "PENDING"

  validation {
    condition     = contains(["PENDING", "NO_EXPIRATION"], var.records_retention_decision)
    error_message = "RD-02 must be PENDING or NO_EXPIRATION."
  }
}

variable "image_base_lifecycle_decision" {
  description = "RD-06: PENDING or NONE."
  type        = string
  default     = "PENDING"

  validation {
    condition     = contains(["PENDING", "NONE"], var.image_base_lifecycle_decision)
    error_message = "RD-06 must be PENDING or NONE."
  }
}

variable "object_lock_decision" {
  description = "RD-07: PENDING or DISABLED; HOM Object Lock cannot be enabled by this root."
  type        = string
  default     = "PENDING"

  validation {
    condition     = contains(["PENDING", "DISABLED"], var.object_lock_decision)
    error_message = "RD-07 must remain PENDING or be explicitly DISABLED."
  }
}
