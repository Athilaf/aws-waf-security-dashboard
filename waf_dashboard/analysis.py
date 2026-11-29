"""Pure analysis logic for AWS WAF sampled/access logs — no AWS calls.

Takes the WAF log record shape AWS itself emits (one JSON object per
request, https://docs.aws.amazon.com/waf/latest/developerguide/logging.html)
and turns a batch of them into the numbers a security dashboard actually
needs: what's getting blocked, by which rule, from where, and whether the
block rate just spiked enough to page someone.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class WafLogRecord:
    action: str
    client_ip: str
    country: str
    terminating_rule_id: str
    timestamp_ms: int

    @staticmethod
    def from_raw(raw: dict) -> "WafLogRecord":
        http_request = raw["httpRequest"]
        return WafLogRecord(
            action=raw["action"],
            client_ip=http_request["clientIp"],
            country=http_request.get("country", "UNKNOWN"),
            terminating_rule_id=raw.get("terminatingRuleId", "Default"),
            timestamp_ms=raw["timestamp"],
        )


def parse_records(raw_records: list[dict]) -> list[WafLogRecord]:
    return [WafLogRecord.from_raw(raw) for raw in raw_records]


def count_by_action(records: list[WafLogRecord]) -> dict[str, int]:
    return dict(Counter(record.action for record in records))


def count_by_rule(records: list[WafLogRecord]) -> dict[str, int]:
    return dict(Counter(record.terminating_rule_id for record in records))


def count_by_country(records: list[WafLogRecord]) -> dict[str, int]:
    return dict(Counter(record.country for record in records))


def top_blocked_ips(records: list[WafLogRecord], limit: int = 5) -> list[tuple[str, int]]:
    blocked = (record.client_ip for record in records if record.action == "BLOCK")
    return Counter(blocked).most_common(limit)


def block_rate(records: list[WafLogRecord]) -> float:
    if not records:
        return 0.0
    blocked = sum(1 for record in records if record.action == "BLOCK")
    return blocked / len(records)


def should_alert(records: list[WafLogRecord], threshold: float = 0.2, minimum_sample: int = 20) -> bool:
    """Flag a spike worth paging on.

    A tiny batch with one blocked request would otherwise clear a 20%
    threshold on noise alone — minimum_sample guards against alerting on a
    sample too small to mean anything.
    """
    if len(records) < minimum_sample:
        return False
    return block_rate(records) >= threshold


def summarize(records: list[WafLogRecord]) -> dict:
    return {
        "total_requests": len(records),
        "by_action": count_by_action(records),
        "by_rule": count_by_rule(records),
        "by_country": count_by_country(records),
        "top_blocked_ips": top_blocked_ips(records),
        "block_rate": block_rate(records),
        "alert": should_alert(records),
    }
