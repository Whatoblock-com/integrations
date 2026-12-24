"""Follow the branches of the exported workflow for one answer of the lookup node."""

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

WORKFLOW = json.loads(
    (Path(__file__).parents[1] / "whatoblock-wazuh-alert-verdict.json").read_text(encoding="utf-8")
)
NODES = {action["id"]: action for action in WORKFLOW["actions"]}
IDS = {action["label"]: action["id"] for action in WORKFLOW["actions"]}
TIME = "%Y-%m-%dT%H:%M:%SZ"
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)


def fill(text, results):
    """Replace each $node.path with its value from the results, as Shuffle does."""

    def value(match):
        node, *path = match.group(1).split(".")
        found = results.get(node)
        for name in path:
            found = found.get(name) if isinstance(found, dict) else None
        if isinstance(found, bool):
            return str(found).lower()
        return found if isinstance(found, str) else json.dumps(found)

    return re.sub(r"\$([a-z_]+(?:\.[A-Za-z_-]+)*)", value, text)


def met(condition, results):
    left = fill(condition["source"]["value"], results)
    right = condition["destination"]["value"]
    test = condition["condition"]["value"]
    if test == "equals":
        outcome = left == right
    elif test == "matches regex":
        outcome = bool(re.search(right, left))
    else:
        raise AssertionError(f"no such test here: {test}")
    # configuration turns the condition around.
    return outcome != condition["condition"]["configuration"]


def run_node(action, results):
    parameters = {p["name"]: fill(p["value"], results) for p in action["parameters"]}
    if action["name"] == "repeat_back_to_me":
        return json.loads(parameters["call"])
    assert action["name"] == "compare_relative_date"
    assert (parameters["equality_test"], parameters["direction"]) == (">", "ahead")
    assert (parameters["offset"], parameters["date_format"]) == ("0", TIME)
    until = datetime.strptime(parameters["timestamp"], TIME).replace(tzinfo=timezone.utc)
    return {"success": True, "result": until >= NOW}


def decisions(answer, status=200, url="https://api.whatoblock.com/v1/ip/192.0.2.10"):
    """The end nodes that run for an answer, with their decision."""
    results = {
        "exec": {"all_fields": {"id": "1", "rule": {"id": "5760"}}},
        "check_address": {"message": {"lookup": "yes", "ip": "192.0.2.10"}},
        "lookup": {"status": status, "url": url, "body": answer, "headers": {}},
    }
    ends, queue = {}, [IDS["lookup"]]
    while queue:
        source = queue.pop()
        for branch in WORKFLOW["branches"]:
            if branch["source_id"] == source and all(
                met(condition, results) for condition in branch["conditions"]
            ):
                node = NODES[branch["destination_id"]]
                results[node["label"]] = run_node(node, results)
                if "decision" in results[node["label"]]:
                    ends[node["label"]] = results[node["label"]]["decision"]
                queue.append(node["id"])
    return ends


def answer(verdict, ahead=None):
    valid_until = (NOW + ahead).strftime(TIME) if ahead is not None else None
    return {"ip": "192.0.2.10", "verdict": verdict, "reasons": [], "valid_until": valid_until}


@pytest.mark.parametrize(
    "verdict,ahead,expected",
    [
        ("malicious", timedelta(days=3), {"malicious": "block"}),
        ("malicious", timedelta(minutes=-5), {"malicious_expired": "context"}),
        ("suspicious", timedelta(days=3), {"suspicious": "review"}),
        ("suspicious", timedelta(minutes=-5), {"suspicious_expired": "context"}),
        ("known_service", None, {"known_service": "suppress"}),
        ("not_seen", None, {}),
    ],
)
def test_each_answer_ends_in_its_node(verdict, ahead, expected):
    assert decisions(answer(verdict, ahead)) == expected


def test_a_failed_or_redirected_lookup_is_not_checked():
    malicious = answer("malicious", timedelta(days=3))
    assert decisions({"code": "rate_limited"}, status=429) == {"not_checked": "not_checked"}
    assert decisions(malicious, url="https://example.net/v1/ip/192.0.2.10") == {
        "not_checked": "not_checked"
    }


def test_ids_and_labels_are_unique_and_every_branch_joins_two_nodes():
    assert len(NODES) == len(IDS) == len(WORKFLOW["actions"])
    nodes = set(NODES) | {trigger["id"] for trigger in WORKFLOW["triggers"]}
    branches = WORKFLOW["branches"]
    assert len({branch["id"] for branch in branches}) == len(branches)
    assert all({b["source_id"], b["destination_id"]} <= nodes for b in branches)
