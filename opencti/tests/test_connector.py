from copy import deepcopy

import pytest
from conftest import message, recorded
from pycti import Indicator

from whatoblock import converter
from whatoblock.client import WhatoblockError
from whatoblock.connector import refusal_reason, tlp_rank
from whatoblock.converter import AUTHOR


def by_type(bundle, stix_type):
    return [o for o in bundle["objects"] if o["type"] == stix_type]


def observable(bundle, ip):
    return next(o for o in bundle["objects"] if o.get("value") == ip)


def ext(obj):
    return next(iter(obj["extensions"].values()))


def our_indicator(ip, revoked=False, author=AUTHOR.id):
    return {
        "id": "indicator-internal-id",
        "standard_id": Indicator.generate_id(f"[ipv4-addr:value = '{ip}']"),
        "revoked": revoked,
        "createdBy": {"standard_id": author},
    }


def test_malicious_creates_an_indicator_until_valid_until(make_connector, helper):
    connector = make_connector("malicious-203.0.113.96.json")
    result = connector.process_message(message("203.0.113.96"))

    assert result == "malicious (score 88), indicator valid until 2027-01-05T02:00:00Z"
    [bundle] = helper.sent
    ip = observable(bundle, "203.0.113.96")
    assert ext(ip)["score"] == 88
    assert sorted(ext(ip)["labels"]) == [
        "whatoblock:c2_server",
        "whatoblock:malicious",
        "whatoblock:malicious_behaviour",
        "whatoblock:scanning",
    ]
    assert ext(ip)["external_references"][0]["url"].endswith("?q=203.0.113.96")

    [indicator] = by_type(bundle, "indicator")
    assert indicator["pattern"] == "[ipv4-addr:value = '203.0.113.96']"
    assert indicator["id"] == Indicator.generate_id(indicator["pattern"])
    assert indicator["valid_from"] == "2026-12-07T03:00:00Z"
    assert indicator["valid_until"] == "2027-01-05T02:00:00Z"
    assert indicator["indicator_types"] == ["malicious-activity"]
    assert indicator["confidence"] == 85
    assert indicator["x_opencti_score"] == 88
    assert indicator["x_opencti_detection"] is True
    assert indicator["created_by_ref"] == AUTHOR.id

    relationships = {r["relationship_type"]: r for r in by_type(bundle, "relationship")}
    assert relationships["based-on"]["source_ref"] == indicator["id"]
    assert relationships["based-on"]["target_ref"] == ip["id"]
    assert by_type(bundle, "autonomous-system")[0]["number"] == 64496
    assert by_type(bundle, "location")[0]["country"] == "CN"
    assert by_type(bundle, "file")[0]["hashes"]["SHA-256"].startswith("01234567")
    assert by_type(bundle, "identity")[0]["name"] == "whatoblock"
    helper.api.stix_domain_object.update_field.assert_not_called()


def test_sample_served_by_two_c2s_becomes_one_file(make_connector, helper):
    make_connector("suspicious-198.51.100.165.json").process_message(message("198.51.100.165"))
    assert len(by_type(helper.sent[0], "file")) == 1


def test_verdict_drop_removes_old_labels_and_revokes_our_indicator(make_connector, helper):
    helper.api.indicator.read.return_value = our_indicator("198.51.100.165")
    connector = make_connector("suspicious-198.51.100.165.json")
    data = message(
        "198.51.100.165",
        labels=[
            "whatoblock:malicious",
            "whatoblock:c2_download",
            "whatoblock:scanning",
            "apt-x",
        ],
    )
    result = connector.process_message(data)

    assert result == (
        "suspicious (score 27), removed whatoblock:c2_download, whatoblock:malicious, "
        "indicator revoked"
    )
    removed = {
        c.kwargs["label_id"] for c in helper.api.stix_cyber_observable.remove_label.call_args_list
    }
    assert removed == {"label-whatoblock:malicious", "label-whatoblock:c2_download"}
    update = helper.api.stix_domain_object.update_field.call_args.kwargs
    assert update["id"] == "indicator-internal-id"
    assert {"key": "revoked", "value": [True]} in update["input"]
    assert {"key": "valid_until", "value": ["2026-12-17T10:30:00Z"]} in update["input"]
    assert {"key": "x_opencti_detection", "value": [False]} in update["input"]

    [bundle] = helper.sent
    assert by_type(bundle, "indicator") == []
    assert sorted(ext(observable(bundle, "198.51.100.165"))["labels"]) == [
        "whatoblock:malicious_earlier",
        "whatoblock:scanning",
        "whatoblock:suspicious",
    ]


def test_malicious_again_reactivates_and_moves_our_revoked_indicator(make_connector, helper):
    helper.api.indicator.read.return_value = our_indicator("203.0.113.96", revoked=True)
    make_connector("malicious-203.0.113.96.json").process_message(message("203.0.113.96"))

    update = helper.api.stix_domain_object.update_field.call_args.kwargs
    assert {"key": "revoked", "value": [False]} in update["input"]
    assert {"key": "valid_until", "value": ["2027-01-05T02:00:00Z"]} in update["input"]
    assert {"key": "x_opencti_score", "value": [88]} in update["input"]
    assert {"key": "x_opencti_detection", "value": [True]} in update["input"]


def test_verdict_change_moves_the_label_of_our_indicator(make_connector, helper):
    indicator = our_indicator("198.51.100.64")
    indicator["objectLabel"] = [
        {"id": "label-whatoblock:malicious", "value": "whatoblock:malicious"},
        {"id": "label-apt-x", "value": "apt-x"},
    ]
    helper.api.indicator.read.return_value = indicator
    connector = make_connector("suspicious-198.51.100.64.json", suspicious_indicators=True)
    connector.process_message(message("198.51.100.64"))

    helper.api.stix_domain_object.remove_label.assert_called_once_with(
        id="indicator-internal-id", label_id="label-whatoblock:malicious"
    )
    [indicator] = by_type(helper.sent[0], "indicator")
    assert indicator["labels"] == ["whatoblock:suspicious"]


OTHER_AUTHOR = "identity--00000000-0000-4000-8000-000000000000"
SCO_EXTENSION = "extension-definition--f93e2c80-4231-4f9a-af8b-95c9bd566a82"


def with_stix_labels(data, *labels):
    """The observable of the message carries `labels` in its bundle, as OpenCTI sends them."""
    for obj in data["stix_objects"]:
        if obj["id"] == data["stix_entity"]["id"]:
            obj.setdefault("extensions", {})[SCO_EXTENSION] = {
                "extension_type": "property-extension",
                "labels": list(labels),
            }
    return data


def test_indicator_of_another_author_is_left_alone(make_connector, helper):
    helper.api.indicator.read.return_value = our_indicator("198.51.100.165", author=OTHER_AUTHOR)
    make_connector("suspicious-198.51.100.165.json").process_message(message("198.51.100.165"))
    helper.api.stix_domain_object.update_field.assert_not_called()


@pytest.mark.parametrize("author", [OTHER_AUTHOR, None])
def test_malicious_leaves_out_an_indicator_of_another_author(make_connector, helper, author):
    indicator = our_indicator("203.0.113.96", author=author)
    if author is None:
        indicator["createdBy"] = None
    helper.api.indicator.read.return_value = indicator
    result = make_connector("malicious-203.0.113.96.json").process_message(message("203.0.113.96"))

    assert result == "malicious (score 88), indicator of another author left as it is"
    [bundle] = helper.sent
    assert by_type(bundle, "indicator") == []
    assert "based-on" not in {r["relationship_type"] for r in by_type(bundle, "relationship")}
    assert ext(observable(bundle, "203.0.113.96"))["score"] == 88
    assert by_type(bundle, "autonomous-system")
    helper.api.stix_domain_object.update_field.assert_not_called()
    helper.api.stix_domain_object.remove_label.assert_not_called()


def test_suspicious_indicator_leaves_out_an_indicator_of_another_author(make_connector, helper):
    helper.api.indicator.read.return_value = our_indicator("198.51.100.64", author=OTHER_AUTHOR)
    connector = make_connector("suspicious-198.51.100.64.json", suspicious_indicators=True)
    connector.process_message(message("198.51.100.64"))
    assert by_type(helper.sent[0], "indicator") == []
    helper.api.stix_domain_object.update_field.assert_not_called()


def test_verdict_drop_sends_the_address_without_old_labels(make_connector, helper):
    data = with_stix_labels(
        message("198.51.100.165", labels=["whatoblock:malicious", "apt-x"]),
        "whatoblock:malicious",
        "apt-x",
    )
    received = deepcopy(data)
    make_connector("suspicious-198.51.100.165.json").process_message(data)

    [bundle] = helper.sent
    assert sorted(ext(observable(bundle, "198.51.100.165"))["labels"]) == [
        "apt-x",
        "whatoblock:malicious_earlier",
        "whatoblock:scanning",
        "whatoblock:suspicious",
    ]
    assert data == received


def test_suspicious_gets_no_indicator_by_default(make_connector, helper):
    make_connector("suspicious-198.51.100.64.json").process_message(message("198.51.100.64"))
    assert by_type(helper.sent[0], "indicator") == []


def test_suspicious_indicator_when_enabled_and_valid_until_ahead(make_connector, helper):
    connector = make_connector("suspicious-198.51.100.64.json", suspicious_indicators=True)
    connector.process_message(message("198.51.100.64"))
    [indicator] = by_type(helper.sent[0], "indicator")
    assert indicator["indicator_types"] == ["anomalous-activity"]
    assert indicator["confidence"] == 45
    assert indicator["valid_until"] == "2026-12-24T04:00:00Z"
    assert indicator["x_opencti_detection"] is False


def test_suspicious_with_past_valid_until_is_context_only(make_connector, helper):
    connector = make_connector("suspicious-198.51.100.165.json", suspicious_indicators=True)
    connector.process_message(message("198.51.100.165"))
    assert by_type(helper.sent[0], "indicator") == []


def test_known_service_scores_zero_without_indicator(make_connector, helper):
    make_connector("known_service-192.0.2.53.json").process_message(message("192.0.2.53"))
    [bundle] = helper.sent
    ip = observable(bundle, "192.0.2.53")
    assert ext(ip)["score"] == 0
    assert sorted(ext(ip)["labels"]) == [
        "whatoblock:allowlisted",
        "whatoblock:known_service",
    ]
    assert by_type(bundle, "indicator") == []


def test_not_seen_writes_nothing_but_takes_our_verdict_off(make_connector, helper):
    helper.api.indicator.read.return_value = our_indicator("192.0.2.129")
    connector = make_connector("not_seen-192.0.2.129.json")
    result = connector.process_message(
        message("192.0.2.129", labels=["whatoblock:suspicious", "whatoblock:scanning"])
    )
    assert result == (
        "not_seen (score 0), removed whatoblock:scanning, whatoblock:suspicious, indicator revoked"
    )
    assert helper.sent == []


def test_not_seen_in_a_playbook_passes_the_bundle_on(make_connector, helper):
    data = message("192.0.2.129", playbook=True)
    make_connector("not_seen-192.0.2.129.json").process_message(data)
    [bundle] = helper.sent
    assert bundle["objects"] == data["stix_objects"]


def test_not_seen_in_a_playbook_passes_the_address_on_without_our_labels(make_connector, helper):
    labels = ["whatoblock:suspicious", "whatoblock:scanning", "apt-x"]
    data = with_stix_labels(message("192.0.2.129", labels=labels, playbook=True), *labels)
    received = deepcopy(data)
    make_connector("not_seen-192.0.2.129.json").process_message(data)

    assert helper.api.stix_cyber_observable.remove_label.call_count == 2
    [bundle] = helper.sent
    assert len(bundle["objects"]) == len(data["stix_objects"])
    assert ext(observable(bundle, "192.0.2.129"))["labels"] == ["apt-x"]
    assert data == received


def test_ipv6_without_evidence_url(make_connector, helper):
    connector = make_connector("suspicious-2001-db8-2087-4287--1.json")
    connector.process_message(message("2001:db8:2087:4287::1", entity_type="IPv6-Addr"))
    ip = observable(helper.sent[0], "2001:db8:2087:4287::1")
    assert "external_references" not in ext(ip)
    helper.api.indicator.read.assert_called_once_with(
        id=Indicator.generate_id("[ipv6-addr:value = '2001:db8:2087:4287::1']")
    )


@pytest.mark.parametrize(
    "answer",
    ["error-401.json", "error-429-quota_exhausted.json", "error-503-unavailable.json"],
)
def test_failed_lookup_fails_the_work_and_changes_nothing(make_connector, helper, answer):
    connector = make_connector(answer, answer)
    data = message("203.0.113.96", labels=["whatoblock:malicious"])
    with pytest.raises(WhatoblockError):
        connector.process_message(data)
    helper.api.stix_cyber_observable.remove_label.assert_not_called()
    helper.api.stix_domain_object.update_field.assert_not_called()
    assert helper.sent == []


def test_failed_lookup_in_a_playbook_passes_the_bundle_on_and_fails(make_connector, helper):
    data = message("203.0.113.96", playbook=True)
    with pytest.raises(WhatoblockError):
        make_connector("error-401.json").process_message(data)
    assert [b["objects"] for b in helper.sent] == [data["stix_objects"]]


def test_answer_with_unexpected_values_changes_nothing(make_connector, helper):
    answer = recorded("malicious-203.0.113.96.json")
    answer["body"]["valid_until"] = "tomorrow"
    helper.api.indicator.read.return_value = our_indicator("203.0.113.96")
    connector = make_connector(answer)
    data = message("203.0.113.96", labels=["whatoblock:suspicious"])
    with pytest.raises(WhatoblockError, match="unexpected values in: valid_until"):
        connector.process_message(data)
    helper.api.stix_cyber_observable.remove_label.assert_not_called()
    helper.api.stix_domain_object.update_field.assert_not_called()
    assert helper.sent == []


@pytest.mark.parametrize(
    "change",
    [
        lambda body: body["c2"]["samples"][0].update(sha256=["x"]),
        lambda body: body["c2"]["samples"][0].update(sha256="not-a-hash"),
        lambda body: body.update(
            last_seen="2099-01-01T00:00:00Z", valid_until="2098-01-01T00:00:00Z"
        ),
    ],
    ids=["sha256 a list", "sha256 not hex", "last_seen after valid_until"],
)
@pytest.mark.parametrize(
    "fixture", ["malicious-203.0.113.96.json", "suspicious-198.51.100.165.json"]
)
def test_answer_the_bundle_cannot_be_built_from_changes_nothing(
    make_connector, helper, change, fixture
):
    answer = recorded(fixture)
    change(answer["body"])
    ip = answer["body"]["ip"]
    helper.api.indicator.read.return_value = our_indicator(ip)
    data = message(ip, labels=["whatoblock:suspicious", "whatoblock:malicious"])
    with pytest.raises(WhatoblockError, match="unexpected values in"):
        make_connector(answer).process_message(data)
    helper.api.stix_cyber_observable.remove_label.assert_not_called()
    helper.api.stix_domain_object.update_field.assert_not_called()
    helper.api.stix_domain_object.remove_label.assert_not_called()
    assert helper.sent == []


@pytest.mark.parametrize("step", ["context_objects", "indicator_objects", "enrich_observable"])
def test_conversion_failure_changes_nothing_in_opencti(make_connector, helper, monkeypatch, step):
    def refuse(*args, **kwargs):
        raise ValueError("cannot convert")

    monkeypatch.setattr(converter, step, refuse)
    helper.api.indicator.read.return_value = our_indicator("203.0.113.96", revoked=True)
    data = message("203.0.113.96", labels=["whatoblock:suspicious"])
    with pytest.raises(ValueError, match="cannot convert"):
        make_connector("malicious-203.0.113.96.json").process_message(data)
    helper.api.stix_cyber_observable.remove_label.assert_not_called()
    helper.api.stix_domain_object.update_field.assert_not_called()
    assert helper.sent == []


def test_conversion_failure_in_a_playbook_passes_the_message_on_unchanged(
    make_connector, helper, monkeypatch
):
    def refuse(*args, **kwargs):
        raise ValueError("cannot convert")

    monkeypatch.setattr(converter, "context_objects", refuse)
    data = message("203.0.113.96", labels=["whatoblock:suspicious"], playbook=True)
    received = deepcopy(data["stix_objects"])
    with pytest.raises(ValueError):
        make_connector("malicious-203.0.113.96.json").process_message(data)
    helper.api.stix_cyber_observable.remove_label.assert_not_called()
    assert [b["objects"] for b in helper.sent] == [received]


def test_playbook_bundle_is_not_sent_twice_when_sending_fails(make_connector, helper):
    helper.send_stix2_bundle.side_effect = RuntimeError("playbook step refused")
    data = message("192.0.2.129", playbook=True)
    with pytest.raises(RuntimeError):
        make_connector("not_seen-192.0.2.129.json").process_message(data)
    assert helper.send_stix2_bundle.call_count == 1


def test_observable_above_max_tlp_is_not_sent(make_connector, helper):
    connector = make_connector()
    result = connector.process_message(message("203.0.113.96", markings=["TLP:RED"]))
    assert "above CONNECTOR_MAX_TLP" in result
    helper.api.indicator.read.assert_not_called()


def test_network_value_is_not_looked_up(make_connector):
    connector = make_connector()
    assert "not a single IP address" in connector.process_message(message("198.51.100.0/24"))


@pytest.mark.parametrize(
    ("value", "rank"),
    [
        ("TLP:CLEAR", 0),
        ("white", 0),
        ("TLP:GREEN", 1),
        ("amber", 2),
        ("amber+strict", 3),
        ("TLP:RED", 4),
    ],
)
def test_tlp_rank(value, rank):
    assert tlp_rank(value) == rank


def test_unknown_tlp_is_refused():
    with pytest.raises(ValueError):
        tlp_rank("TLP:PURPLE")


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("fe80::1%eth0", "has an IPv6 zone id, which the API does not accept"),
        ("2001:db8::1%1", "has an IPv6 zone id, which the API does not accept"),
        (" 192.0.2.1", "is not a single IP address"),
        ("192.0.2.1 ", "is not a single IP address"),
        ("192.0.2.0/24", "is not a single IP address"),
        ("192.0.2.01", "is not a single IP address"),
        ("0000:0000:0000:0000:0000:ffff:192.000.002.001", "is not a single IP address"),
        ("example.org", "is not a single IP address"),
        ("192.0.2.1", None),
        ("2001:db8::1", None),
        ("::ffff:192.0.2.1", None),
    ],
)
def test_refusal_reason_matches_what_the_api_refuses(value, reason):
    assert refusal_reason(value) == reason


def test_ipv6_zone_id_is_refused_without_a_lookup(make_connector, helper):
    connector = make_connector()
    result = connector.process_message(message("fe80::1%eth0", entity_type="IPv6-Addr"))
    assert result == (
        "'fe80::1%eth0' has an IPv6 zone id, which the API does not accept, nothing sent"
    )
    helper.api.indicator.read.assert_not_called()


def test_refused_key_fails_the_next_message_without_a_request(make_connector, helper):
    connector = make_connector("error-401.json")
    with pytest.raises(WhatoblockError, match="401 unauthorized"):
        connector.process_message(message("192.0.2.1"))
    # No answer left: a request would fail the test with IndexError
    with pytest.raises(WhatoblockError, match="no request sent"):
        connector.process_message(message("192.0.2.2"))


@pytest.mark.parametrize("flag", ["connect_validate_before_import", "force_validation"])
def test_bundle_for_validation_updates_nothing_through_the_api(make_connector, helper, flag):
    setattr(helper, flag, True)
    helper.api.indicator.read.return_value = our_indicator("192.0.2.129")
    result = make_connector("not_seen-192.0.2.129.json").process_message(
        message("192.0.2.129", labels=["whatoblock:suspicious"])
    )
    assert result == "not_seen (score 0), earlier results left as they are while validation is on"
    helper.api.stix_cyber_observable.remove_label.assert_not_called()
    helper.api.stix_domain_object.update_field.assert_not_called()


def test_bundle_for_validation_does_not_refresh_our_indicator(make_connector, helper):
    helper.connect_validate_before_import = True
    helper.api.indicator.read.return_value = our_indicator("203.0.113.96", revoked=True)
    make_connector("malicious-203.0.113.96.json").process_message(message("203.0.113.96"))
    helper.api.stix_domain_object.update_field.assert_not_called()
    assert by_type(helper.sent[0], "indicator")


def test_validation_in_a_draft_updates_the_draft(make_connector, helper):
    helper.connect_validate_before_import = True
    helper.draft_id = "draft-1"
    helper.api.indicator.read.return_value = our_indicator("192.0.2.129")
    make_connector("not_seen-192.0.2.129.json").process_message(
        message("192.0.2.129", labels=["whatoblock:suspicious"])
    )
    helper.api.stix_cyber_observable.remove_label.assert_called_once()
    helper.api.stix_domain_object.update_field.assert_called_once()


def test_playbook_with_validation_passes_our_labels_on(make_connector, helper):
    """No label came off through the API, so none is dropped from the bundle."""
    helper.connect_validate_before_import = True
    labels = ["whatoblock:suspicious", "apt-x"]
    data = with_stix_labels(message("192.0.2.129", labels=labels, playbook=True), *labels)
    make_connector("not_seen-192.0.2.129.json").process_message(data)
    helper.api.stix_cyber_observable.remove_label.assert_not_called()
    [bundle] = helper.sent
    assert bundle["objects"] == data["stix_objects"]


def test_bundle_for_validation_names_what_it_left(make_connector, helper):
    helper.connect_validate_before_import = True
    result = make_connector("suspicious-198.51.100.165.json").process_message(
        message("198.51.100.165", labels=["whatoblock:malicious"])
    )
    assert result.endswith(", earlier results left to validation")
