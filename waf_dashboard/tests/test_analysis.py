from waf_dashboard.analysis import (
    WafLogRecord,
    block_rate,
    count_by_action,
    count_by_country,
    count_by_rule,
    parse_records,
    should_alert,
    summarize,
    top_blocked_ips,
)


def _raw(action="ALLOW", client_ip="1.1.1.1", country="US", rule="Default", ts=1000):
    return {
        "action": action,
        "httpRequest": {"clientIp": client_ip, "country": country},
        "terminatingRuleId": rule,
        "timestamp": ts,
    }


def test_parse_records_maps_raw_waf_log_shape():
    records = parse_records([_raw(action="BLOCK", client_ip="2.2.2.2", country="BR", rule="RateLimit")])

    assert records == [
        WafLogRecord(
            action="BLOCK",
            client_ip="2.2.2.2",
            country="BR",
            terminating_rule_id="RateLimit",
            timestamp_ms=1000,
        )
    ]


def test_parse_records_defaults_missing_country_and_rule():
    record = parse_records([{"action": "ALLOW", "httpRequest": {"clientIp": "3.3.3.3"}, "timestamp": 1}])[0]

    assert record.country == "UNKNOWN"
    assert record.terminating_rule_id == "Default"


def test_count_by_action():
    records = parse_records([_raw(action="ALLOW"), _raw(action="BLOCK"), _raw(action="BLOCK")])

    assert count_by_action(records) == {"ALLOW": 1, "BLOCK": 2}


def test_count_by_rule():
    records = parse_records([_raw(rule="RateLimit"), _raw(rule="RateLimit"), _raw(rule="CommonRuleSet")])

    assert count_by_rule(records) == {"RateLimit": 2, "CommonRuleSet": 1}


def test_count_by_country():
    records = parse_records([_raw(country="US"), _raw(country="BR"), _raw(country="US")])

    assert count_by_country(records) == {"US": 2, "BR": 1}


def test_top_blocked_ips_ignores_allowed_requests():
    records = parse_records(
        [
            _raw(action="BLOCK", client_ip="9.9.9.9"),
            _raw(action="BLOCK", client_ip="9.9.9.9"),
            _raw(action="BLOCK", client_ip="8.8.8.8"),
            _raw(action="ALLOW", client_ip="7.7.7.7"),
        ]
    )

    assert top_blocked_ips(records, limit=2) == [("9.9.9.9", 2), ("8.8.8.8", 1)]


def test_block_rate_empty_batch_is_zero():
    assert block_rate([]) == 0.0


def test_block_rate_computes_fraction():
    records = parse_records([_raw(action="BLOCK"), _raw(action="BLOCK"), _raw(action="ALLOW"), _raw(action="ALLOW")])

    assert block_rate(records) == 0.5


def test_should_alert_false_below_minimum_sample_even_if_all_blocked():
    records = parse_records([_raw(action="BLOCK")] * 5)

    assert should_alert(records, threshold=0.2, minimum_sample=20) is False


def test_should_alert_true_above_threshold_with_enough_samples():
    records = parse_records([_raw(action="BLOCK")] * 10 + [_raw(action="ALLOW")] * 10)

    assert should_alert(records, threshold=0.2, minimum_sample=20) is True


def test_should_alert_false_below_threshold():
    records = parse_records([_raw(action="BLOCK")] * 2 + [_raw(action="ALLOW")] * 18)

    assert should_alert(records, threshold=0.2, minimum_sample=20) is False


def test_summarize_shape():
    records = parse_records([_raw(action="BLOCK", client_ip="1.2.3.4", country="BR", rule="RateLimit")])

    result = summarize(records)

    assert result["total_requests"] == 1
    assert result["by_action"] == {"BLOCK": 1}
    assert result["by_rule"] == {"RateLimit": 1}
    assert result["by_country"] == {"BR": 1}
    assert result["top_blocked_ips"] == [("1.2.3.4", 1)]
    assert result["block_rate"] == 1.0
    assert result["alert"] is False
