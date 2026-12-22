import json

import pytest
import yaml
from conftest import API, ROOT, answer_from

CONTENT = ROOT / "content"
EVENT_INDICES = [
    "wazuh-events-v5-access-management",
    "wazuh-events-v5-applications",
    "wazuh-events-v5-cloud-services",
    "wazuh-events-v5-network-activity",
    "wazuh-events-v5-other",
    "wazuh-events-v5-security",
    "wazuh-events-v5-system-activity",
]


def calls(indexer, method, prefix):
    return [body for m, path, body in indexer.calls if m == method and path.startswith(prefix)]


def test_rules_belong_to_the_integration():
    integration = yaml.safe_load((CONTENT / "integration.yml").read_text())
    for path in (CONTENT / "rules").glob("*.yml"):
        rule = yaml.safe_load(path.read_text())
        assert rule["logsource"]["product"] == integration["metadata"]["title"], path.name
        assert rule["enabled"] is True and rule["status"] and rule["level"], path.name
        assert rule["detection"]["selection"]["wazuh.integration.name"] == "whatoblock"


def test_decoder_reads_the_lines_enrich_writes(module, batch, clock):
    decoder = yaml.safe_load((CONTENT / "decoders" / "decoder_whatoblock_0.yml").read_text())
    assert decoder["name"] == module.DECODER
    prefix = decoder["check"].split('"', 1)[1].rsplit('"', 1)[0].replace('\\"', '"')
    line = json.dumps(module.summarise(batch["results"][0], clock.now), separators=(",", ":"))
    assert line.startswith(prefix)
    failed = json.dumps(module.failure("198.51.100.11", "unavailable"), separators=(",", ":"))
    assert failed.startswith(prefix)


def test_install_into_an_empty_custom_space(module, indexer, capsys):
    assert module.main(["install"]) == 0
    integration = calls(indexer, "POST", "/_plugins/_content_manager/integrations")
    assert integration[0]["resource"]["metadata"]["title"] == "whatoblock"
    assert integration[0]["resource"]["category"] == "security"
    decoder = calls(indexer, "POST", "/_plugins/_content_manager/decoders")
    assert decoder[0]["integration"] == "id-1"
    assert decoder[0]["resource"]["name"] == "decoder/whatoblock/0"
    rules = calls(indexer, "POST", "/_plugins/_content_manager/rules")
    assert sorted(rule["resource"]["level"] for rule in rules) == [
        "high",
        "informational",
        "low",
        "medium",
    ]
    policy = calls(indexer, "PUT", "/_plugins/_content_manager/policy/draft")[0]["resource"]
    assert policy["root_decoder"] == "id-2"
    assert policy["metadata"] == {
        "title": "Custom space",
        "author": "Custom",
        "description": "Custom space",
        "documentation": "",
        "references": [],
    }
    promotions = calls(indexer, "POST", "/_plugins/_content_manager/promote")
    assert [promotion["space"] for promotion in promotions] == ["draft", "test"]
    assert promotions[0]["changes"]["decoders"] == [{"id": "id-2", "operation": "add"}]
    assert promotions[0]["changes"]["policy"] == [
        {"id": "4a2bbfac-1235-37ba-ac04-0cefe3ecace0", "operation": "update"}
    ]
    detector = calls(indexer, "POST", "/_plugins/_security_analytics/detectors")[-1]
    assert detector["name"] == "whatoblock"
    assert detector["detector_type"] == "whatoblock"
    assert detector["inputs"][0]["detector_input"]["indices"] == EVENT_INDICES
    assert detector["inputs"][0]["detector_input"]["custom_rules"] == [
        {"id": f"id-{n}"} for n in range(3, 7)
    ]
    assert json.loads(capsys.readouterr().out) == {
        "integration": "id-1",
        "decoder": "id-2",
        "detector": "detector-1",
    }


def test_install_again_updates_and_keeps_the_detector_settings(module, indexer):
    module.main(["install"])
    indexer.detectors[0]["_source"]["triggers"] = [{"name": "page the on call", "severity": "1"}]
    indexer.calls.clear()
    assert module.main(["install"]) == 0
    for kind in ("integrations", "decoders", "rules"):
        assert calls(indexer, "POST", f"/_plugins/_content_manager/{kind}") == []
    assert len(calls(indexer, "PUT", "/_plugins/_content_manager/rules/")) == 4
    assert calls(indexer, "PUT", "/_plugins/_content_manager/policy") == []
    detector = calls(indexer, "PUT", "/_plugins/_security_analytics/detectors/detector-1")[0]
    assert detector["triggers"] == [{"name": "page the on call", "severity": "1"}]


def test_install_leaves_someone_elses_draft_changes(module, indexer):
    module.main(["install"])
    assert indexer.waiting["draft"] == [("decoders", "someone-elses-decoder", "add")]


def test_install_refuses_another_root_decoder(module, indexer, capsys):
    indexer.policy["root_decoder"] = "a-custom-root"
    assert module.main(["install"]) == 1
    assert "another root decoder (a-custom-root)" in capsys.readouterr().err
    assert calls(indexer, "POST", "/_plugins/_content_manager/promote") == []


@pytest.fixture
def lists(module, indexer, http, batch, tmp_path):
    module.main(["install"])
    indexer.calls.clear()
    (tmp_path / "api-key").write_text("test-key\n")
    http.add_callback("POST", API, callback=answer_from(batch))

    def run(*addresses):
        indexer.addresses = addresses
        return module.main(
            [
                "rules",
                "--state",
                str(tmp_path / "rules.json"),
                "--api-key-file",
                str(tmp_path / "api-key"),
            ]
        )

    return run


def list_rules(indexer):
    return {
        rule["metadata"]["title"]: rule
        for rule in indexer.rules.values()
        if rule["metadata"]["title"].startswith("whatoblock list: ")
    }


def test_rules_lists_listed_verdicts(lists, indexer, capsys):
    assert (
        lists(
            "203.0.113.96",
            "203.0.113.224",
            "203.0.113.64",
            "203.0.113.165",
            "198.51.100.11",
            "198.51.100.134",
        )
        == 0
    )
    rules = list_rules(indexer)
    assert {
        title: rule["detection"]["selection"]["source.ip"] for title, rule in rules.items()
    } == {
        "whatoblock list: malicious source {{source.ip}}": ["203.0.113.224", "203.0.113.96"],
        # 203.0.113.165 is suspicious, but its valid_until has passed.
        "whatoblock list: suspicious source {{source.ip}}": ["203.0.113.64"],
        "whatoblock list: known service {{source.ip}}": ["198.51.100.11"],
    }
    assert {rule["level"] for rule in rules.values()} == {"high", "medium", "informational"}
    detector = indexer.detectors[0]["_source"]["inputs"][0]["detector_input"]
    assert len(detector["custom_rules"]) == 7
    summary = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert summary["listed"] == 4 and summary["list_rules"] == 3 and summary["rules_changed"] == 3


def test_rules_are_written_only_when_a_list_changed(lists, indexer, clock):
    lists("203.0.113.96")
    indexer.calls.clear()
    clock.now += 3601
    assert lists("203.0.113.96") == 0
    assert calls(indexer, "PUT", "/_plugins/_content_manager/rules/") == []
    assert calls(indexer, "POST", "/_plugins/_content_manager/promote") == []


def test_rules_drop_addresses_whose_valid_until_passed(lists, indexer, clock):
    lists("203.0.113.96", "203.0.113.224", "198.51.100.11")
    clock.now += 4 * 86400 + 3600  # 21 December 12:00: 203.0.113.224 ended at 06:00
    assert lists() == 0
    rules = list_rules(indexer)
    assert list(rules) == ["whatoblock list: malicious source {{source.ip}}"]
    assert rules["whatoblock list: malicious source {{source.ip}}"]["detection"]["selection"] == {
        "source.ip": ["203.0.113.96"]
    }
    promotions = calls(indexer, "POST", "/_plugins/_content_manager/promote")
    # The known_service line of 198.51.100.11 is kept for a day.
    assert {"id": "id-8", "operation": "remove"} in promotions[-2]["changes"]["rules"]


def test_long_lists_are_split(module, clock):
    known = {
        f"198.51.{n // 250}.{n % 250}": {
            "verdict": "malicious",
            "valid_until": "2027-01-01T00:00:00Z",
            "checked": clock.now,
        }
        for n in range(600)
    }
    rules = module.list_rules(known, clock.now)
    assert {
        title: len(rule["detection"]["selection"]["source.ip"]) for title, rule in rules.items()
    } == {
        "whatoblock list: malicious source {{source.ip}}": 250,
        "whatoblock list: malicious source {{source.ip}} (part 2)": 250,
        "whatoblock list: malicious source {{source.ip}} (part 3)": 100,
    }


def test_a_failed_promotion_is_completed_by_the_next_run(module, lists, indexer, clock):
    request = indexer.request

    def refuse_promotion(method, path, body=None):
        if method == "POST" and path == "/_plugins/_content_manager/promote":
            raise module.IndexerError("POST /_plugins/_content_manager/promote: 500")
        return request(method, path, body)

    indexer.request = refuse_promotion
    assert lists("203.0.113.96") == 1
    assert indexer.waiting["draft"][-1] == ("rules", "id-7", "add")
    indexer.request = request
    clock.now += 60
    assert lists() == 0
    assert indexer.custom_rules[-1] == "id-7"
    assert ("rules", "id-7", "add") not in indexer.waiting["draft"] + indexer.waiting["test"]


def test_uninstall_removes_what_install_made(module, indexer, capsys):
    assert module.main(["install"]) == 0
    capsys.readouterr()
    assert module.main(["uninstall"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "detectors_deleted": ["detector-1"],
        "resources_deleted": 6,
    }
    assert indexer.integration is None and indexer.decoder is None and indexer.rules == {}
    assert indexer.policy["root_decoder"] == ""
    assert indexer.detectors == []
    assert indexer.waiting["test"] == []
    assert indexer.waiting["draft"] == [("decoders", "someone-elses-decoder", "add")]


def test_uninstall_without_the_integration_changes_nothing(module, indexer, capsys):
    assert module.main(["uninstall"]) == 0
    assert json.loads(capsys.readouterr().out) == {"detectors_deleted": [], "resources_deleted": 0}
    assert calls(indexer, "POST", "/_plugins/_content_manager/promote") == []


def test_malicious_and_suspicious_rules_skip_expired_answers():
    """An answer past its valid_until is tagged whatoblock:expired and raises no finding."""
    for name in ("rule_101301_malicious.yml", "rule_101302_suspicious.yml"):
        detection = yaml.safe_load((CONTENT / "rules" / name).read_text())["detection"]
        assert detection["condition"] == "selection and not expired", name
        assert detection["expired"] == {"tags": "whatoblock:expired"}, name


def test_message_of_an_answer_past_valid_until_says_was(module, batch, clock):
    entry = dict(batch["results"][0], valid_until="2026-12-17T09:00:00Z")
    line = module.summarise(entry, clock.now)["whatoblock"]
    assert line["expired"] is True
    assert line["message"].startswith("203.0.113.96 was malicious until 2026-12-17T09:00:00Z")
