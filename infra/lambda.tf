locals {
  dashboard = var.github_client_id != ""

  # You store both by hand, see README.md. If Terraform made it, the value
  # would end up in the state file.
  client_secret_param = "/valet/github-client-secret"
  ntfy_url_param      = "/valet/ntfy-url"
  parameters = concat(
    local.dashboard ? [local.client_secret_param] : [],
    var.approval_alerts ? [local.ntfy_url_param] : [],
  )
}

data "archive_file" "lambda" {
  type             = "zip"
  source_file      = "${path.module}/../bin/lambda/bootstrap" # from make build-lambda
  output_path      = "${path.module}/../bin/lambda.zip"
  output_file_mode = "0755"
}

resource "aws_lambda_function" "valet" {
  function_name    = "valet"
  description      = "Valet credential broker"
  role             = aws_iam_role.lambda.arn
  runtime          = "provided.al2023"
  architectures    = ["arm64"]
  handler          = "bootstrap"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  memory_size      = 512
  timeout          = 29 # Valet itself stops after 25 s, and the gateway after 30 s

  environment {
    variables = merge({
      VALET_ENV        = "prod"
      VALET_KMS_KEY_ID = aws_kms_key.valet.arn
      VALET_PUBLIC_URL = "https://${local.api_host}"
      }, local.dashboard ? {
      VALET_DASHBOARD_URL              = "https://app.${var.domain}"
      VALET_GITHUB_CLIENT_ID           = var.github_client_id
      VALET_GITHUB_OWNER_ID            = tostring(var.github_owner_id)
      VALET_GITHUB_CLIENT_SECRET_PARAM = local.client_secret_param
      } : {}, var.approval_alerts ? {
      VALET_NTFY_URL_PARAM = local.ntfy_url_param
    } : {})
  }

  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy.lambda]
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/valet"
  retention_in_days = 30
}

resource "aws_iam_role" "lambda" {
  name               = "valet-lambda"
  assume_role_policy = data.aws_iam_policy_document.assume.json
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

# The role gets nothing for KMS here: the key's own policy allows it (kms.tf).
resource "aws_iam_role_policy" "lambda" {
  name   = "valet"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda.json
}

data "aws_iam_policy_document" "lambda" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda.arn}:*"]
  }

  # For each table, only the calls that the code makes.
  dynamic "statement" {
    for_each = local.tables
    content {
      actions = [for a in statement.value.actions : "dynamodb:${a}"]
      resources = concat(
        [aws_dynamodb_table.valet[statement.key].arn],
        statement.value.index == null ? [] : ["${aws_dynamodb_table.valet[statement.key].arn}/index/${statement.value.index.name}"],
      )
    }
  }

  dynamic "statement" {
    for_each = length(local.parameters) > 0 ? [1] : []
    content {
      actions   = ["ssm:GetParameter"]
      resources = [for p in local.parameters : "arn:${data.aws_partition.current.partition}:ssm:${var.region}:${data.aws_caller_identity.current.account_id}:parameter${p}"]
    }
  }
}
