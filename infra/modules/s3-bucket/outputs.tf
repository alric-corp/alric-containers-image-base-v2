output "name" {
  description = "Bucket name."
  value       = aws_s3_bucket.this.bucket
}

output "arn" {
  description = "Bucket ARN, built from the name so that it is known at plan time."
  value       = "arn:aws:s3:::${aws_s3_bucket.this.bucket}"
}

# Run assertions reach only root values and module outputs, never the resources
# inside a called module: this projection exposes the configured values (CL-10 6.4).
output "settings" {
  description = "Configured values of the bucket and of every control."
  value = {
    force_destroy       = aws_s3_bucket.this.force_destroy
    object_lock_enabled = aws_s3_bucket.this.object_lock_enabled
    tags                = aws_s3_bucket.this.tags
    control_buckets = toset(concat(
      [
        aws_s3_bucket_ownership_controls.this.bucket,
        aws_s3_bucket_public_access_block.this.bucket,
        aws_s3_bucket_server_side_encryption_configuration.this.bucket,
        aws_s3_bucket_policy.this.bucket,
      ],
      aws_s3_bucket_versioning.this[*].bucket,
      aws_s3_bucket_lifecycle_configuration.this[*].bucket,
    ))
    object_ownership = one(aws_s3_bucket_ownership_controls.this.rule).object_ownership
    public_access_block = {
      block_public_acls       = aws_s3_bucket_public_access_block.this.block_public_acls
      block_public_policy     = aws_s3_bucket_public_access_block.this.block_public_policy
      ignore_public_acls      = aws_s3_bucket_public_access_block.this.ignore_public_acls
      restrict_public_buckets = aws_s3_bucket_public_access_block.this.restrict_public_buckets
    }
    encryption = {
      sse_algorithm            = one(one(aws_s3_bucket_server_side_encryption_configuration.this.rule).apply_server_side_encryption_by_default).sse_algorithm
      bucket_key_enabled       = one(aws_s3_bucket_server_side_encryption_configuration.this.rule).bucket_key_enabled
      blocked_encryption_types = one(aws_s3_bucket_server_side_encryption_configuration.this.rule).blocked_encryption_types
    }
    versioning_status = one(aws_s3_bucket_versioning.this[*].versioning_configuration[0].status)
    policy            = aws_s3_bucket_policy.this.policy
    # Each rule is projected; the whole rule would carry the deprecated prefix.
    lifecycle_rules = [
      for rule in flatten(aws_s3_bucket_lifecycle_configuration.this[*].rule) : {
        id      = rule.id
        status  = rule.status
        filters = length(rule.filter)
        filter = [
          for filter in rule.filter : {
            prefix = filter.prefix
            tag    = filter.tag
            conjunction = [
              for and_filter in filter.and : {
                prefix = and_filter.prefix
                tags   = and_filter.tags
              }
            ]
          }
        ]
        expiration_days              = try(rule.expiration[0].days, null)
        expired_object_delete_marker = try(rule.expiration[0].expired_object_delete_marker, null)
        noncurrent_days              = try(rule.noncurrent_version_expiration[0].noncurrent_days, null)
        abort_incomplete_upload_days = try(rule.abort_incomplete_multipart_upload[0].days_after_initiation, null)
        transitions                  = length(rule.transition) + length(rule.noncurrent_version_transition)
      }
    ]
  }
}
