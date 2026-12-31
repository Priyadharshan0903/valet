resource "aws_sns_topic" "alerts" {
  name = "valet-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

locals {
  # Each log line that matches a pattern counts as one.
  log_metrics = {
    rate_limited = {
      log_group = aws_cloudwatch_log_group.gateway.name
      pattern   = "{ $.status = \"429\" }"
    }
    denied = {
      log_group = aws_cloudwatch_log_group.lambda.name
      pattern   = "{ $.msg = \"proxy request\" && $.decision = \"denied:*\" }"
    }
  }

  # The limits are per 5 minutes. They are meant for one owner with a few agents.
  alarms = {
    server-errors = {
      description = "Valet or the gateway failed (5xx)"
      namespace   = "AWS/ApiGateway"
      metric      = "5xx"
      dimensions  = { ApiId = aws_apigatewayv2_api.valet.id }
      limit       = 5
    }
    rate-limited = {
      description = "Many requests over the rate limit (429). An agent may be stuck in a loop"
      namespace   = "Valet"
      metric      = "rate_limited"
      dimensions  = {}
      limit       = 50
    }
    denied = {
      description = "Many refused requests. An agent may be trying things it is not allowed to do"
      namespace   = "Valet"
      metric      = "denied"
      dimensions  = {}
      limit       = 25
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "valet" {
  for_each = local.log_metrics

  name           = "valet-${each.key}"
  log_group_name = each.value.log_group
  pattern        = each.value.pattern

  metric_transformation {
    namespace = "Valet"
    name      = each.key
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "valet" {
  for_each = local.alarms

  alarm_name          = "valet-${each.key}"
  alarm_description   = each.value.description
  namespace           = each.value.namespace
  metric_name         = each.value.metric
  dimensions          = each.value.dimensions
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = each.value.limit
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_budgets_budget" "monthly" {
  name         = "valet-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = { ACTUAL = 80, FORECASTED = 100 }
    content {
      notification_type          = notification.key
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      subscriber_email_addresses = [var.alert_email]
    }
  }
}
