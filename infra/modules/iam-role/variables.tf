variable "name" {
  description = "Exact role name of D-A4; the only inline policy has the same name."
  type        = string

  validation {
    condition     = can(regex("^distroless-v2-dev-[a-z]+$", var.name)) && length(var.name) <= 64
    error_message = "A managed role of this foundation is named distroless-v2-dev-<purpose>, at most 64 characters."
  }
}

variable "description" {
  description = "Role description."
  type        = string
}

variable "assume_role_policy" {
  description = "Trust policy as JSON text."
  type        = string
}

variable "permission_policy" {
  description = "The only inline permission policy, as JSON text."
  type        = string
}

variable "tags" {
  description = "Tags of the role: the base tags of the root plus Purpose."
  type        = map(string)
}
