import re
from xml.etree import ElementTree

from conftest import ROOT, load_script

RULES = ROOT / "rules" / "whatoblock_rules.xml"


def rules():
    return {rule.get("id"): rule for rule in ElementTree.parse(RULES).getroot().iter("rule")}


def test_ids_in_the_reserved_range():
    ids = [int(rule_id) for rule_id in rules()]
    assert len(ids) == len(set(ids))
    assert all(100900 <= rule_id <= 100919 for rule_id in ids)


def test_parents_exist():
    by_id = rules()
    for rule in by_id.values():
        for parent in rule.iter("if_sid"):
            assert parent.text in by_id


def test_levels():
    levels = {rule_id: int(rule.get("level")) for rule_id, rule in rules().items()}
    assert levels["100901"] == 12  # malicious
    assert levels["100902"] == 6  # suspicious
    assert levels["100903"] == 3  # suspicious after valid_until
    assert levels["100904"] < 3  # known_service, below the default log_alert_level
    assert levels["100906"] == 3  # not checked
    assert levels["100910"] == 12
    assert levels["100912"] < 3


def test_rules_read_fields_the_integration_sends():
    module = load_script("custom_whatoblock_rules", ROOT / "integrations" / "custom-whatoblock.py")
    sent = set(module.summarise(_answer())) | {"expired", "source", "cached", "error"}
    for rule_id, rule in rules().items():
        if not rule_id.startswith("10090"):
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
        "ip": "222.140.182.96",
        "verdict": "malicious",
        "score": 88,
        "reasons": [],
        "valid_until": None,
    }
