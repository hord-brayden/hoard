# Hoard Backup: everything it needs in one file. `terraform destroy` removes it all (the bucket only once its
# 30-day locks have passed). Account-specific values live in backend.hcl and terraform.tfvars, which are not committed.

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
  }
  backend "s3" {} # terraform init -backend-config=backend.hcl
}

variable "region" {
  type    = string
  default = "us-west-2"
}
variable "app_origin" {
  description = "The only web page allowed to call the server from a browser."
  type        = string
  default     = "https://hoard-vault.pages.dev"
}
variable "alert_email" {
  description = "Where the budget alert goes."
  type        = string
  sensitive   = true
}
variable "monthly_budget_usd" {
  type    = number
  default = 5
}

provider "aws" {
  region = var.region
  default_tags { tags = { Project = "hoard-backup" } }
}

data "aws_caller_identity" "me" {}
locals {
  name = "hoard-backup"
}

# ---------- Storage: encrypted vault files, every version kept and locked for 30 days ----------

resource "aws_s3_bucket" "vaults" {
  bucket              = "${local.name}-${data.aws_caller_identity.me.account_id}"
  object_lock_enabled = true
}

resource "aws_s3_bucket_versioning" "vaults" {
  bucket = aws_s3_bucket.vaults.id
  versioning_configuration { status = "Enabled" }
}

# COMPLIANCE mode: no one, including the account owner, can delete or overwrite a saved version for 30 days.
resource "aws_s3_bucket_object_lock_configuration" "vaults" {
  bucket = aws_s3_bucket.vaults.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 30
    }
  }
  depends_on = [aws_s3_bucket_versioning.vaults]
}

resource "aws_s3_bucket_public_access_block" "vaults" {
  bucket                  = aws_s3_bucket.vaults.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "vaults" {
  bucket = aws_s3_bucket.vaults.id
  rule { object_ownership = "BucketOwnerEnforced" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "vaults" {
  bucket = aws_s3_bucket.vaults.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

# Keep the newest 30 older versions of each vault; anything older goes once its lock has passed.
resource "aws_s3_bucket_lifecycle_configuration" "vaults" {
  bucket = aws_s3_bucket.vaults.id
  rule {
    id     = "keep-30-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days           = 31
      newer_noncurrent_versions = 30
    }
    abort_incomplete_multipart_upload { days_after_initiation = 1 }
  }
  depends_on = [aws_s3_bucket_versioning.vaults]
}

data "aws_iam_policy_document" "bucket" {
  statement {
    sid       = "EncryptedConnectionsOnly"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.vaults.arn, "${aws_s3_bucket.vaults.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "vaults" {
  bucket     = aws_s3_bucket.vaults.id
  policy     = data.aws_iam_policy_document.bucket.json
  depends_on = [aws_s3_bucket_public_access_block.vaults]
}

# ---------- Members, invites and rate counters (hashes only) ----------

resource "aws_dynamodb_table" "members" {
  name                        = local.name
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "pk"
  deletion_protection_enabled = true
  attribute {
    name = "pk"
    type = "S"
  }
  ttl {
    attribute_name = "ttl"
    enabled        = true
  }
  point_in_time_recovery { enabled = true }
}

# ---------- The server ----------

data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = "${path.module}/../src"
  output_path = "${path.module}/.build/lambda.zip"
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${local.name}"
  retention_in_days = 14
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "${local.name}-lambda"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

# The server can read and add versions and touch its own table. It cannot delete a vault file, change the bucket,
# or reach anything else in the account.
data "aws_iam_policy_document" "lambda" {
  statement {
    actions   = ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"]
    resources = ["${aws_s3_bucket.vaults.arn}/v/*"]
  }
  statement {
    actions   = ["s3:ListBucketVersions"]
    resources = [aws_s3_bucket.vaults.arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["v/*"]
    }
  }
  statement {
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"]
    resources = [aws_dynamodb_table.members.arn]
  }
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda.arn}:*"]
  }
}

resource "aws_iam_role_policy" "lambda" {
  name   = "${local.name}-access"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda.json
}

resource "aws_lambda_function" "server" {
  function_name                  = local.name
  role                           = aws_iam_role.lambda.arn
  runtime                        = "nodejs22.x"
  architectures                  = ["arm64"]
  handler                        = "aws.handler"
  filename                       = data.archive_file.lambda.output_path
  source_code_hash               = data.archive_file.lambda.output_base64sha256
  memory_size                    = 256
  timeout                        = 10
  reserved_concurrent_executions = 5 # caps both speed and cost under a flood of junk requests
  environment {
    variables = {
      TABLE  = aws_dynamodb_table.members.name
      BUCKET = aws_s3_bucket.vaults.id
    }
  }
  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy.lambda]
}

resource "aws_lambda_function_url" "server" {
  function_name      = aws_lambda_function.server.function_name
  authorization_type = "NONE" # access is checked by the server itself: invite, then per-vault secret
  cors {
    allow_origins  = [var.app_origin]
    allow_methods  = ["GET", "PUT", "POST"]
    allow_headers  = ["authorization", "content-type"]
    expose_headers = ["x-hoard-version"]
    max_age        = 3600
  }
}

# Public URLs need two grants: to call the URL, and to invoke the function through it (and only through it).
resource "aws_lambda_permission" "url" {
  statement_id           = "PublicFunctionUrl"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.server.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "url_invoke" {
  statement_id             = "PublicFunctionUrlInvoke"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.server.function_name
  principal                = "*"
  invoked_via_function_url = true
}

# ---------- Cost guard ----------

resource "aws_ce_cost_allocation_tag" "project" {
  tag_key = "Project"
  status  = "Active"
}

resource "aws_budgets_budget" "monthly" {
  name         = "${local.name}-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"
  cost_filter {
    name   = "TagKeyValue"
    values = ["user:Project$hoard-backup"]
  }
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.alert_email]
  }
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }
}

output "url" { value = aws_lambda_function_url.server.function_url }
output "bucket" { value = aws_s3_bucket.vaults.id }
output "table" { value = aws_dynamodb_table.members.name }
