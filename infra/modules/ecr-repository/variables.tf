variable "name" {
  description = "Exact private repository name (CL-10 section 3.3)."
  type        = string

  validation {
    condition = (
      length(var.name) >= 2 &&
      length(var.name) <= 256 &&
      can(regex("^[a-z0-9]+((\\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\\.|_|__|-+)[a-z0-9]+)*)*$", var.name))
    )
    error_message = "A repository name has 2 to 256 characters and follows the ECR repository name pattern."
  }
}

variable "lifecycle_policy" {
  description = "ECR lifecycle policy as JSON text (CL-10 section 10)."
  type        = string

  validation {
    condition     = can(jsondecode(var.lifecycle_policy).rules)
    error_message = "The lifecycle policy is a JSON document with the key rules."
  }
}

variable "tags" {
  description = "Tags of the repository: the base tags of the root plus Purpose and, for image-base, Artifact."
  type        = map(string)
}
