variable "trusted_principal_arns" {
  description = "IAM users or roles of account 712107929769 that may assume the managed conformance role; supplied by the owner, never defaulted (CL-10 section 5)."
  type = object({
    conformance = list(string)
  })

  validation {
    condition = alltrue([
      for principals in [var.trusted_principal_arns.conformance] :
      length(principals) > 0 && length(principals) == length(distinct(principals))
    ])
    error_message = "The conformance role needs at least one trusted principal, without repetitions."
  }

  validation {
    condition = alltrue([
      for arn in var.trusted_principal_arns.conformance :
      can(regex("^arn:aws:iam::712107929769:(user|role)/[A-Za-z0-9_+=,.@-]+(/[A-Za-z0-9_+=,.@-]+)*$", arn))
    ])
    error_message = "Trusted principals are exact IAM user or role ARNs of account 712107929769: no wildcard, no account root, no other account."
  }

  validation {
    condition = alltrue([
      for arn in var.trusted_principal_arns.conformance :
      !strcontains(arn, "/aws-reserved/") && !startswith(arn, "arn:aws:iam::712107929769:role/distroless-v2-") && arn != "arn:aws:iam::712107929769:role/itau-github-repo-factory-distroless-v2"
    ])
    error_message = "IAM Identity Center roles, the managed foundation roles and the external operator cannot be trusted principals (CL-10 section 12)."
  }
}
