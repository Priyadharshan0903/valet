output "url" {
  description = "Set VALET_URL to this."
  value       = "https://${local.api_host}"
}

output "certificate_record" {
  description = "Add this record at your DNS provider first. It proves to AWS that the domain is yours."
  value = [for o in aws_acm_certificate.api.domain_validation_options : {
    type  = o.resource_record_type
    name  = o.resource_record_name
    value = o.resource_record_value
  }]
}

output "api_record" {
  description = "Add this record last. It points the domain at the gateway."
  value = {
    type  = "CNAME"
    name  = local.api_host
    value = aws_apigatewayv2_domain_name.api.domain_name_configuration[0].target_domain_name
  }
}
