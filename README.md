# AWS WAF Security Review & Dashboard

[![Tests](https://github.com/Athilaf/aws-waf-security-dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/Athilaf/aws-waf-security-dashboard/actions/workflows/ci.yml)

A baseline AWS WAF setup for a security review engagement: rate limiting,
AWS-managed rule groups, full request logging, a pre-wired CloudWatch
dashboard — plus a standalone Python module that turns the raw WAF log
stream into the numbers an actual security review reads (what's getting
blocked, by which rule, from where, and whether it's a spike worth paging
on).

## The problem this solves

A web ACL that just sits there "protecting" an app isn't a security review —
it's a checkbox. The actual value is in the follow-up questions a client
asks: *is it blocking the right things? is a rule too aggressive and
rejecting real traffic? is there a spike right now?* Answering those needs
the logs turned into numbers, not a wall of JSON.

## Architecture

```mermaid
flowchart LR
    Client[Client request] --> ACL[WAF Web ACL]

    subgraph ACL["WAF Web ACL — rules evaluated in priority order"]
        R1["1. RateLimit\n(2000 req/5min per IP)"]
        R2["2. AWSManagedRulesCommonRuleSet"]
        R3["3. AWSManagedRulesKnownBadInputsRuleSet"]
    end

    ACL -->|allowed| App[Protected resource\nALB / API Gateway / AppSync]
    ACL -->|blocked| Logs[CloudWatch Logs\naws-waf-logs-*]

    Logs --> Dashboard[CloudWatch Dashboard\nallowed vs blocked, by rule]
    Logs --> Analysis[waf_dashboard Python module\ntop blocked IPs, block rate, alert threshold]
```

## Rule evaluation order

Rules run in priority order and the first match wins — a request blocked by
`RateLimit` never reaches the managed rule groups.

```mermaid
sequenceDiagram
    participant C as Client
    participant Rate as Rule 1: RateLimit
    participant Common as Rule 2: CommonRuleSet
    participant Bad as Rule 3: KnownBadInputs
    participant App as Protected resource

    C->>Rate: request
    alt over rate limit
        Rate-->>C: BLOCK
    else within limit
        Rate->>Common: evaluate
        alt matches OWASP-style pattern
            Common-->>C: BLOCK
        else clean
            Common->>Bad: evaluate
            alt known bad input (SQLi/LFI markers etc.)
                Bad-->>C: BLOCK
            else clean
                Bad->>App: ALLOW
            end
        end
    end
```

## What's in this repository

- **`terraform/`** — the web ACL itself (rate-based rule + two AWS-managed
  rule groups), a CloudWatch log group encrypted with a dedicated
  customer-managed KMS key, the logging configuration wiring the ACL to that
  log group, a pre-built CloudWatch dashboard (allowed/blocked volume, and
  the split by rule), and an optional association to an existing ALB/API
  Gateway/AppSync resource (`associated_resource_arn` — left unassociated by
  default so the module can be applied and inspected before being wired to
  a live resource).
- **`waf_dashboard/analysis.py`** — pure log-analysis logic, no AWS calls:
  parses the WAF log record shape AWS itself emits, and computes block
  rate, blocked requests by rule/country, top blocked IPs, and
  `should_alert` (a block-rate threshold with a minimum-sample guard, so a
  5-request batch with one block doesn't fire a false alarm). 12 tests in
  `waf_dashboard/tests/`.

## Running the tests yourself

```bash
pip install pytest
pytest waf_dashboard/tests -v
```

## What's validated by CI (and what isn't)

`.github/workflows/ci.yml` runs the Python test suite, plus
`terraform fmt -check`, `terraform validate`, `tflint` and `checkov`
against the Terraform — all static, none of it requires an AWS account.
This is a reference implementation to adapt into a real security review's
infrastructure, not a hosted service.

## License

MIT — see `LICENSE`.
