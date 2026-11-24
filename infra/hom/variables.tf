variable "records_retention_readiness" {
  description = "RD-02 readiness remains PENDING until the approved period and recovery-safe lifecycle are implemented."
  type        = string
  default     = "PENDING"

  validation {
    condition     = var.records_retention_readiness == "PENDING"
    error_message = "RD-02 readiness cannot be opened before its approved, recovery-safe lifecycle is implemented."
  }
}

variable "image_base_lifecycle_readiness" {
  description = "RD-06 readiness remains PENDING until promotion-aware retention preserves the complete three-release OCI closure."
  type        = string
  default     = "PENDING"

  validation {
    condition     = var.image_base_lifecycle_readiness == "PENDING"
    error_message = "RD-06 readiness cannot be opened before promotion-aware three-release retention is implemented."
  }
}
