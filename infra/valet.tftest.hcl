# Runs without an AWS account: terraform test

mock_provider "aws" {
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "archive" {}

variables {
  domain      = "example.com"
  alert_email = "owner@example.com"
}

run "only_the_gateway_with_iam_reaches_the_admin_api" {
  command = plan

  assert {
    condition     = aws_apigatewayv2_route.owner.route_key == "ANY /cli/admin/{proxy+}" && aws_apigatewayv2_route.owner.authorization_type == "AWS_IAM"
    error_message = "/cli/admin must need an AWS identity"
  }
  assert {
    condition     = alltrue([for r in aws_apigatewayv2_route.open : !strcontains(r.route_key, "/cli") && !strcontains(r.route_key, "$default")])
    error_message = "an open route reaches /cli/admin"
  }
  assert {
    condition     = aws_apigatewayv2_api.valet.disable_execute_api_endpoint
    error_message = "the default endpoint must be off"
  }
}

run "data_is_protected" {
  command = plan

  assert {
    condition     = alltrue([for t in aws_dynamodb_table.valet : t.deletion_protection_enabled])
    error_message = "every table needs deletion protection"
  }
  assert {
    condition     = alltrue([for n in ["valet_secrets", "valet_clients", "valet_admin"] : aws_dynamodb_table.valet[n].point_in_time_recovery[0].enabled])
    error_message = "secrets, clients and admin need point-in-time recovery"
  }
}

run "a_url_is_not_a_domain" {
  command = plan
  variables {
    domain = "https://example.com"
  }
  expect_failures = [var.domain]
}

run "the_dashboard_is_off_by_default" {
  command = plan
  assert {
    condition     = !contains(keys(aws_lambda_function.valet.environment[0].variables), "VALET_DASHBOARD_URL")
    error_message = "no login settings without a GitHub app"
  }
}

run "the_dashboard_needs_an_owner" {
  command = plan
  variables {
    github_client_id = "client"
  }
  expect_failures = [var.github_owner_id]
}

run "the_dashboard_can_be_turned_on" {
  command = plan
  variables {
    github_client_id = "client"
    github_owner_id  = 4242
  }
  assert {
    condition     = aws_lambda_function.valet.environment[0].variables.VALET_GITHUB_OWNER_ID == "4242"
    error_message = "the owner must reach Valet"
  }
}
