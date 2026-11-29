output "web_acl_arn" {
  description = "ARN of the web ACL — pass as associated_resource_arn's counterpart when wiring to an ALB/API Gateway/AppSync."
  value       = aws_wafv2_web_acl.this.arn
}

output "dashboard_name" {
  description = "Name of the CloudWatch dashboard (view it under CloudWatch > Dashboards)."
  value       = aws_cloudwatch_dashboard.waf.dashboard_name
}

output "log_group_name" {
  description = "CloudWatch log group receiving WAF request logs."
  value       = aws_cloudwatch_log_group.waf.name
}

output "kms_key_arn" {
  description = "ARN of the customer-managed key encrypting the WAF log group."
  value       = aws_kms_key.waf.arn
}
