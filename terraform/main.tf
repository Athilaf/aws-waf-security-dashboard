data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

# Customer-managed key, shared by the log group (encryption at rest for the
# WAF logs) and anything else in this module that needs one. The explicit
# policy adds the CloudWatch Logs service principal on top of the account
# root — Logs can't use a CMK to encrypt a log group unless its key policy
# says so.
resource "aws_kms_key" "waf" {
  description         = "CMK for WAF log group encryption."
  enable_key_rotation = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableAccountRootFullAccess"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid    = "AllowCloudWatchLogsEncryption"
        Effect = "Allow"
        Principal = {
          Service = "logs.${data.aws_region.current.name}.amazonaws.com"
        }
        Action = [
          "kms:Encrypt*",
          "kms:Decrypt*",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:Describe*",
        ]
        Resource = "*"
        Condition = {
          ArnLike = {
            "kms:EncryptionContext:aws:logs:arn" = "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:aws-waf-logs-${var.name}"
          }
        }
      }
    ]
  })
}

# Name must start with "aws-waf-logs-" — WAFv2 only accepts that prefix as a
# direct CloudWatch Logs destination.
resource "aws_cloudwatch_log_group" "waf" {
  name              = "aws-waf-logs-${var.name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.waf.arn
}

resource "aws_wafv2_web_acl" "this" {
  name        = var.name
  description = "Baseline security review ACL: rate limiting plus AWS-managed common rule sets."
  scope       = var.scope

  default_action {
    allow {}
  }

  rule {
    name     = "RateLimit"
    priority = 1

    action {
      block {}
    }

    statement {
      rate_based_statement {
        limit              = var.rate_limit
        aggregate_key_type = "IP"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name}-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 2

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name}-common-rule-set"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 3

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name}-known-bad-inputs"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = var.name
    sampled_requests_enabled   = true
  }
}

resource "aws_wafv2_web_acl_logging_configuration" "this" {
  resource_arn            = aws_wafv2_web_acl.this.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]
}

resource "aws_wafv2_web_acl_association" "this" {
  count        = var.associated_resource_arn == null ? 0 : 1
  resource_arn = var.associated_resource_arn
  web_acl_arn  = aws_wafv2_web_acl.this.arn
}

# Pre-wired view of the three metrics that matter day-to-day: overall
# allowed/blocked volume, and the split between the two managed rule groups
# actually doing the blocking.
resource "aws_cloudwatch_dashboard" "waf" {
  dashboard_name = "${var.name}-security"

  dashboard_body = jsonencode({
    widgets = [
      {
        type   = "metric"
        x      = 0
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "Allowed vs blocked requests"
          view   = "timeSeries"
          region = data.aws_region.current.name
          stat   = "Sum"
          period = 300
          metrics = [
            ["AWS/WAFV2", "AllowedRequests", "WebACL", var.name, "Rule", "ALL", "Region", data.aws_region.current.name],
            ["AWS/WAFV2", "BlockedRequests", "WebACL", var.name, "Rule", "ALL", "Region", data.aws_region.current.name],
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "Blocked requests by rule"
          view   = "timeSeries"
          region = data.aws_region.current.name
          stat   = "Sum"
          period = 300
          metrics = [
            ["AWS/WAFV2", "BlockedRequests", "WebACL", var.name, "Rule", "RateLimit", "Region", data.aws_region.current.name],
            ["AWS/WAFV2", "BlockedRequests", "WebACL", var.name, "Rule", "AWSManagedRulesCommonRuleSet", "Region", data.aws_region.current.name],
            ["AWS/WAFV2", "BlockedRequests", "WebACL", var.name, "Rule", "AWSManagedRulesKnownBadInputsRuleSet", "Region", data.aws_region.current.name],
          ]
        }
      },
    ]
  })
}
