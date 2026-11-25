# One general purpose bucket and its explicit controls (CL-10 sections 3.2 and 3.3).
# Every control names the configured bucket name, which is known at plan time; the
# bucket policy is applied last, after every control it relies on.
resource "aws_s3_bucket" "this" {
  bucket              = var.name
  force_destroy       = false
  object_lock_enabled = var.object_lock_enabled
  tags                = var.tags

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_ownership_controls" "this" {
  bucket = aws_s3_bucket.this.bucket

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  bucket                  = aws_s3_bucket.this.bucket
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.bucket

  rule {
    bucket_key_enabled       = false
    blocked_encryption_types = ["SSE-C"]

    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# A NeverEnabled bucket has no versioning resource at all: once enabled, versioning
# can only be suspended, never returned to "never enabled" (CL-10 section 3.5).
resource "aws_s3_bucket_versioning" "this" {
  count  = var.versioning == "Enabled" ? 1 : 0
  bucket = aws_s3_bucket.this.bucket

  versioning_configuration {
    status = "Enabled"
  }
}

# DISPOSABLE_1_DAY: rule A (A' without versioning) and, on a versioned bucket, rule B,
# which stays separate because Days and ExpiredObjectDeleteMarker cannot share a rule.
resource "aws_s3_bucket_lifecycle_configuration" "this" {
  count  = var.lifecycle_profile == "NONE" ? 0 : 1
  bucket = aws_s3_bucket.this.bucket

  dynamic "rule" {
    for_each = var.lifecycle_profile == "DISPOSABLE_1_DAY" ? [1] : []

    content {
      id     = "expire-after-1-day"
      status = "Enabled"

      filter {}

      expiration {
        days = 1
      }

      dynamic "noncurrent_version_expiration" {
        for_each = var.versioning == "Enabled" ? [1] : []

        content {
          noncurrent_days = 1
        }
      }

      abort_incomplete_multipart_upload {
        days_after_initiation = 1
      }
    }
  }

  dynamic "rule" {
    for_each = (
      var.lifecycle_profile == "DISPOSABLE_1_DAY" && var.versioning == "Enabled" ? [1] : []
    )

    content {
      id     = "remove-expired-delete-markers"
      status = "Enabled"

      filter {}

      expiration {
        expired_object_delete_marker = true
      }
    }
  }

  dynamic "rule" {
    for_each = var.lifecycle_profile == "HOM_90_DAY_TAGGED" ? ["receipts", "evidence", "approvals"] : []

    content {
      id     = "hom-retire-${rule.value}"
      status = "Enabled"

      filter {
        and {
          prefix = "v2/HOM/${rule.value}/"
          tags   = { "factory-hom-retire" = "v1" }
        }
      }

      expiration {
        days = 90
      }

      noncurrent_version_expiration {
        noncurrent_days = 90
      }
    }
  }

  dynamic "rule" {
    for_each = var.lifecycle_profile == "HOM_90_DAY_TAGGED" ? ["receipts", "evidence", "approvals"] : []

    content {
      id     = "hom-retire-markers-${rule.value}"
      status = "Enabled"

      filter {
        prefix = "v2/HOM/${rule.value}/"
      }

      expiration {
        expired_object_delete_marker = true
      }
    }
  }

  depends_on = [aws_s3_bucket_versioning.this]
}

resource "aws_s3_bucket_policy" "this" {
  bucket = aws_s3_bucket.this.bucket
  policy = var.policy

  depends_on = [
    aws_s3_bucket_ownership_controls.this,
    aws_s3_bucket_public_access_block.this,
    aws_s3_bucket_server_side_encryption_configuration.this,
    aws_s3_bucket_versioning.this,
    aws_s3_bucket_lifecycle_configuration.this,
  ]
}
