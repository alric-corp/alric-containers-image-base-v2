variable "object_lock_decision" {
  description = "RD-07: PENDING, DISABLED, or ENABLED. PENDING must not be used for apply."
  type        = string
  default     = "PENDING"

  validation {
    condition     = contains(["PENDING", "DISABLED", "ENABLED"], var.object_lock_decision)
    error_message = "RD-07 must be PENDING, DISABLED, or ENABLED."
  }
}

variable "ecr_encryption_decision" {
  description = "RD-08: PENDING, AES256, or KMS."
  type        = string
  default     = "PENDING"

  validation {
    condition     = contains(["PENDING", "AES256", "KMS"], var.ecr_encryption_decision)
    error_message = "RD-08 must be PENDING, AES256, or KMS."
  }
}

variable "ecr_kms_key_id" {
  description = "Owner-approved KMS key ID or ARN for ECR repositories."
  type        = string
  default     = null
}
