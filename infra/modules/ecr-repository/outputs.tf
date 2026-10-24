output "name" {
  description = "Repository name."
  value       = aws_ecr_repository.this.name
}

output "repository_url" {
  description = "Repository URL; computed, so unknown until apply."
  value       = aws_ecr_repository.this.repository_url
}

output "settings" {
  description = "Configured values of the repository and of its lifecycle policy."
  value = {
    image_tag_mutability = aws_ecr_repository.this.image_tag_mutability
    exclusion_filters = [
      for exclusion in aws_ecr_repository.this.image_tag_mutability_exclusion_filter : {
        filter      = exclusion.filter
        filter_type = exclusion.filter_type
      }
    ]
    encryption_types     = [for encryption in aws_ecr_repository.this.encryption_configuration : encryption.encryption_type]
    scan_on_push         = one(aws_ecr_repository.this.image_scanning_configuration).scan_on_push
    force_delete         = aws_ecr_repository.this.force_delete
    tags                 = aws_ecr_repository.this.tags
    lifecycle_repository = aws_ecr_lifecycle_policy.this.repository
    lifecycle_policy     = aws_ecr_lifecycle_policy.this.policy
  }
}
