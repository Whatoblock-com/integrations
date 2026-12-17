import json
from pathlib import Path

from whatoblock_elastic.sync import INDEX

RULES = Path(__file__).parent.parent / "rules" / "whatoblock-rules.ndjson"


def load():
    return [json.loads(line) for line in RULES.read_text().splitlines()]


def test_rules_are_indicator_match_rules_on_our_index():
    rules = load()
    assert len({rule["rule_id"] for rule in rules}) == len(rules) == 2
    for rule in rules:
        assert rule["type"] == "threat_match"
        assert rule["threat_index"] == [INDEX]
        assert rule["threat_indicator_path"] == "threat.indicator"
        fields = {entry["entries"][0]["field"] for entry in rule["threat_mapping"]}
        assert fields == {"source.ip", "destination.ip"}


def test_each_rule_filters_on_verdict_and_valid_until():
    by_verdict = {rule["severity"]: rule["threat_query"] for rule in load()}
    assert by_verdict["high"] == 'whatoblock.verdict : "malicious" and whatoblock.valid_until > now'
    assert by_verdict["low"] == 'whatoblock.verdict : "suspicious" and whatoblock.valid_until > now'


def test_lookback_covers_an_hourly_sync():
    for rule in load():
        assert rule["interval"] == "1h"
        assert rule["from"] == "now-3h"
