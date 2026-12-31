locals {
  api_host = "api.${var.domain}"

  # Valet checks these itself. Only /cli/admin has no login in Valet, so the
  # gateway asks for an AWS identity there.
  open_routes = ["GET /healthz", "ANY /v1/{proxy+}", "ANY /admin/{proxy+}", "ANY /auth/{proxy+}"]
}

resource "aws_apigatewayv2_api" "valet" {
  name                         = "valet"
  protocol_type                = "HTTP"
  disable_execute_api_endpoint = true # the custom domain is the only way in
}

resource "aws_apigatewayv2_integration" "lambda" {
  api_id                 = aws_apigatewayv2_api.valet.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.valet.invoke_arn
  payload_format_version = "2.0"
  timeout_milliseconds   = 30000
}

resource "aws_lambda_permission" "gateway" {
  statement_id  = "gateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.valet.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.valet.execution_arn}/*/*"
}

resource "aws_apigatewayv2_route" "open" {
  for_each = toset(local.open_routes)

  api_id             = aws_apigatewayv2_api.valet.id
  route_key          = each.value
  authorization_type = "NONE"
  target             = "integrations/${aws_apigatewayv2_integration.lambda.id}"
}

resource "aws_apigatewayv2_route" "owner" {
  api_id             = aws_apigatewayv2_api.valet.id
  route_key          = "ANY /cli/admin/{proxy+}"
  authorization_type = "AWS_IAM"
  target             = "integrations/${aws_apigatewayv2_integration.lambda.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.valet.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_rate_limit  = var.throttle.rate
    throttling_burst_limit = var.throttle.burst
  }

  # No headers, query string or body, because those can hold credentials.
  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.gateway.arn
    format = jsonencode({
      request_id = "$context.requestId"
      time       = "$context.requestTime"
      ip         = "$context.identity.sourceIp"
      route      = "$context.routeKey"
      status     = "$context.status"
      latency_ms = "$context.responseLatency"
      caller     = "$context.identity.userArn"
    })
  }
}

resource "aws_cloudwatch_log_group" "gateway" {
  name              = "/aws/apigateway/valet"
  retention_in_days = 30
}

resource "aws_acm_certificate" "api" {
  domain_name       = local.api_host
  validation_method = "DNS"

  lifecycle {
    create_before_destroy = true
  }
}

# Waits until you have added the DNS record from the certificate_record output.
resource "aws_acm_certificate_validation" "api" {
  certificate_arn = aws_acm_certificate.api.arn
}

resource "aws_apigatewayv2_domain_name" "api" {
  domain_name = local.api_host

  domain_name_configuration {
    certificate_arn = aws_acm_certificate_validation.api.certificate_arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }
}

resource "aws_apigatewayv2_api_mapping" "api" {
  api_id      = aws_apigatewayv2_api.valet.id
  domain_name = aws_apigatewayv2_domain_name.api.id
  stage       = aws_apigatewayv2_stage.default.id
}
