variable "name" {
  description = "Exact general purpose bucket name of D-A4 (CL-10 section 3)."
  type        = string

  validation {
    condition = (
      length(var.name) >= 3 &&
      length(var.name) <= 63 &&
      can(regex("^[a-z0-9][a-z0-9-]*[a-z0-9]$", var.name)) &&
      !strcontains(var.name, "--") &&
      !startswith(var.name, "xn--") &&
      !startswith(var.name, "sthree-") &&
      !startswith(var.name, "amzn-s3-demo-") &&
      !endswith(var.name, "-s3alias")
    )
    error_message = "A bucket name has 3 to 63 lowercase letters, digits or single hyphens, starts and ends with a letter or digit, and has no reserved prefix or suffix."
  }
}

variable "versioning" {
  description = "Enabled, or NeverEnabled for a bucket whose versioning is never configured (CL-10 section 3.5)."
  type        = string

  validation {
    condition     = contains(["Enabled", "NeverEnabled"], var.versioning)
    error_message = "versioning is Enabled or NeverEnabled."
  }
}

variable "policy" {
  description = "Complete bucket policy as JSON text; its first statement denies insecure transport."
  type        = string

  validation {
    condition     = try(jsondecode(var.policy).Statement[0].Sid, null) == "DenyInsecureTransport"
    error_message = "The first statement of a bucket policy is DenyInsecureTransport."
  }
}

variable "lifecycle_profile" {
  description = "NONE, DISPOSABLE_1_DAY for conformance, or HOM_90_DAY_TAGGED for eligible HOM records."
  type        = string

  validation {
    condition     = contains(["NONE", "DISPOSABLE_1_DAY", "HOM_90_DAY_TAGGED"], var.lifecycle_profile)
    error_message = "lifecycle_profile is NONE, DISPOSABLE_1_DAY, or HOM_90_DAY_TAGGED."
  }
}

variable "tags" {
  description = "Tags of the bucket: the base tags of the root plus Purpose."
  type        = map(string)
}

variable "object_lock_enabled" {
  description = "Explicit Object Lock choice for shared callers; the HOM root always sets false."
  type        = bool
  default     = false
}
