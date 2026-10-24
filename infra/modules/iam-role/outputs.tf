output "name" {
  description = "Role name."
  value       = aws_iam_role.this.name
}

output "settings" {
  description = "Configured values of the role, of its inline policy and of the exclusive controls."
  value = {
    max_session_duration   = aws_iam_role.this.max_session_duration
    permissions_boundary   = aws_iam_role.this.permissions_boundary
    path                   = aws_iam_role.this.path
    assume_role_policy     = aws_iam_role.this.assume_role_policy
    tags                   = aws_iam_role.this.tags
    inline_policy_name     = aws_iam_role_policy.this.name
    inline_policy_role     = aws_iam_role_policy.this.role
    permission_policy      = aws_iam_role_policy.this.policy
    exclusive_policy_names = aws_iam_role_policies_exclusive.this.policy_names
    exclusive_policy_arns  = aws_iam_role_policy_attachments_exclusive.this.policy_arns
  }
}
