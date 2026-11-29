variable "name" {
  description = "Name prefix for the WAF and related resources."
  type        = string
  default     = "security-review"
}

variable "scope" {
  description = "REGIONAL (ALB, API Gateway, AppSync) or CLOUDFRONT. CLOUDFRONT web ACLs must be created in us-east-1."
  type        = string
  default     = "REGIONAL"

  validation {
    condition     = contains(["REGIONAL", "CLOUDFRONT"], var.scope)
    error_message = "scope must be REGIONAL or CLOUDFRONT."
  }
}

variable "rate_limit" {
  description = "Max requests from a single IP per 5-minute window before the RateLimit rule blocks it."
  type        = number
  default     = 2000
}

variable "associated_resource_arn" {
  description = <<-EOT
    ARN of the ALB, API Gateway stage, or AppSync API to protect. Leave null
    to provision the web ACL standalone (e.g. to inspect it before wiring it
    to a live resource) — association is optional precisely so this module
    can be applied ahead of the resource it will eventually guard.
  EOT
  type        = string
  default     = null
}

variable "log_retention_days" {
  description = "Retention for the WAF CloudWatch log group."
  type        = number
  default     = 365
}
