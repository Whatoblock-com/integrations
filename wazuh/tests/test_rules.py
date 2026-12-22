import re
from xml.etree import ElementTree

from conftest import ROOT, load_script

RULES = ROOT / "rules" / "whatoblock_rules.xml"
CDB_RULES = ROOT / "rules" / "whatoblock_cdb_rules.xml"


def rules(*paths):
    found = {}
    for path in paths or (RULES, CDB_RULES):
        for rule in ElementTree.parse(path).getroot().iter("rule"):
            assert rule.get("id") not in found
            found[rule.get("id")] = rule
    return found


def test_each_way_has_its_own_file():
    """Without the list, analysisd ignores the list rules and warns at each start."""
    assert all(rule.find("list") is None for rule in rules(RULES).values())
    assert all(rule.find("list") is not None for rule in rules(CDB_RULES).values())


def test_ids_in_the_reserved_range():
    ids = [int(rule_id) for rule_id in rules()]
    assert len(ids) == len(set(ids))
    assert all(101300 <= rule_id <= 101319 for rule_id in ids)


def test_parents_exist():
    by_id = rules()
    for rule in by_id.values():
        for parent in rule.iter("if_sid"):
            for parent_id in parent.text.split(","):
                assert parent_id.strip() in by_id


def test_levels():
    levels = {rule_id: int(rule.get("level")) for rule_id, rule in rules().items()}
    assert levels["101301"] == 12  # malicious
    assert levels["101302"] == 6  # suspicious
    assert levels["101303"] == 3  # suspicious after valid_until
    assert levels["101304"] < 3  # known_service, below the default log_alert_level
    assert levels["101306"] == 3  # not checked
    assert levels["101310"] == 12
    assert levels["101312"] < 3


def test_rules_read_fields_the_integration_sends():
    module = load_script("custom_whatoblock_rules", ROOT / "integrations" / "custom-whatoblock.py")
    sent = set(module.summarise(_answer())) | {"expired", "source", "cached", "error"}
    for rule_id, rule in rules().items():
        if not rule_id.startswith("10130"):
            continue
        names = [field.get("name") for field in rule.iter("field")]
        names += re.findall(r"\$\(([^)]+)\)", rule.findtext("description"))
        for name in names:
            if name == "integration":
                continue
            top, _, rest = name.partition(".")
            assert top == "whatoblock"
            assert rest.split(".")[0] in sent, name


def test_cdb_values_match_what_the_builder_writes():
    values = {
        rule.find("list").get("check_value")
        for rule in rules().values()
        if rule.find("list") is not None
    }
    assert values == {"malicious", "suspicious", "known_service"}


def _answer():
    return {
        "ip": "203.0.113.96",
        "verdict": "malicious",
        "score": 88,
        "reasons": [],
        "valid_until": None,
    }


def test_past_valid_until_lowers_malicious_and_suspicious():
    """Rule 101303 takes over from 101301 and 101302 when the answer's valid_until has passed."""
    rule = rules()["101303"]
    parents = [p.strip() for p in rule.find("if_sid").text.split(",")]
    assert parents == ["101301", "101302"]
    assert rule.find("field").get("name") == "whatoblock.expired"
    assert int(rule.get("level")) == 3
