import json
from pathlib import Path
from unittest.mock import patch

import pytest
import requests
from requests.structures import CaseInsensitiveDict

import whatoblock

FIXTURES = Path(__file__).parent / "fixtures"
KEY = "test-key-0000"


def recorded(name):
    record = json.loads((FIXTURES / name).read_text())
    response = requests.Response()
    response.status_code = record["status"]
    response.headers = CaseInsensitiveDict(record["headers"])
    response._content = json.dumps(record["body"]).encode()
    return response


def query(value="222.140.182.96", attribute_type="ip-src", taxonomy_tags=None, **extra):
    config = {"api_key": KEY}
    if taxonomy_tags is not None:
        config["taxonomy_tags"] = taxonomy_tags
    return json.dumps({"module": "whatoblock", attribute_type: value, "config": config, **extra})


def run(*answers, **kwargs):
    with (
        patch.object(whatoblock.requests, "get", side_effect=[recorded(a) for a in answers]) as get,
        patch.object(whatoblock.time, "sleep") as sleep,
    ):
        result = whatoblock.handler(query(**kwargs))
    return result, get, sleep


def address_row(result):
    return result["results"][-1]


def rows_of(result, attribute_type):
    return [row for row in result["results"] if row["types"] == [attribute_type]]


def verdict_tags(row):
    return [tag for tag in row["tags"] if tag.startswith("whatoblock:verdict=")]


def test_discovery():
    assert whatoblock.handler(False) is False
    assert whatoblock.introspection()["input"] == ["ip-src", "ip-dst", "ip-src|port", "ip-dst|port"]
    assert "format" not in whatoblock.introspection()
    meta = whatoblock.version()
    assert meta["config"] == whatoblock.moduleconfig
    assert list(meta["config"]) == ["api_key", "taxonomy_tags"]
    assert meta["module-type"] == ["expansion"]


def test_request_sends_the_key_in_a_header():
    _, get, _ = run("malicious-c2-server.json")
    (url,), kwargs = get.call_args
    assert url == "https://api.whatoblock.com/v1/ip/222.140.182.96"
    assert KEY not in url
    assert kwargs["headers"]["X-API-Key"] == KEY
    assert kwargs["headers"]["User-Agent"] == "whatoblock-misp/1.0"


def test_malicious_c2_server():
    result, _, _ = run("malicious-c2-server.json")
    row = address_row(result)
    assert row["types"] == ["ip-src"] and row["values"] == ["222.140.182.96"]
    assert row["tags"] == [
        'whatoblock:verdict="malicious"',
        'whatoblock:reason="c2_server"',
        'whatoblock:reason="malicious_behaviour"',
        'whatoblock:reason="scanning"',
    ]
    # By default only whatoblock tags are managed, so tags of other taxonomies are never taken off.
    assert set(row["remove_tags"]) == whatoblock.WHATOBLOCK_TAGS - set(row["tags"])
    assert 'whatoblock:verdict="suspicious"' in row["remove_tags"]
    assert not any(tag.startswith(("ioc:", "rsit:", "tor:", "false-positive:")) for tag in row["remove_tags"])
    [text] = rows_of(result, "text")
    assert text["values"] == [
        "222.140.182.96 malicious until 2027-01-05T02:00:00Z: c2_server, malicious_behaviour, scanning"
    ]
    [link] = rows_of(result, "link")
    assert link["values"] == ["https://whatoblock.com/tcp-udp-scanner/ip?q=222.140.182.96"]
    assert "tags" not in text and "tags" not in link


def test_malicious_c2_server_with_taxonomy_tags():
    result, _, _ = run("malicious-c2-server.json", taxonomy_tags="true")
    row = address_row(result)
    assert row["tags"] == [
        'whatoblock:verdict="malicious"',
        'whatoblock:reason="c2_server"',
        'whatoblock:reason="malicious_behaviour"',
        'whatoblock:reason="scanning"',
        'ioc:artifact-state="malicious"',
        'rsit:malicious-code="c2-server"',
        'rsit:intrusion-attempts="exploit"',
        'rsit:information-gathering="scanner"',
        'rsit:intrusion-attempts="brute-force"',
    ]
    assert set(row["remove_tags"]) == (whatoblock.WHATOBLOCK_TAGS | whatoblock.TAXONOMY_TAGS) - set(row["tags"])


def test_malicious_c2_download():
    result, _, _ = run("malicious-c2-download.json", taxonomy_tags="1")
    tags = address_row(result)["tags"]
    assert 'rsit:malicious-code="infected-system"' in tags
    assert 'rsit:malicious-code="c2-server"' in tags
    assert 'ioc:artifact-state="malicious"' in tags


def test_suspicious_malicious_earlier_is_context_only():
    result, _, _ = run("suspicious-malicious-earlier.json", taxonomy_tags="true")
    row = address_row(result)
    assert row["tags"] == [
        'whatoblock:verdict="suspicious"',
        'whatoblock:reason="malicious_earlier"',
        'whatoblock:reason="scanning"',
        'rsit:information-gathering="scanner"',
    ]
    # The reasons it had while malicious stay out of the tags and go into the text.
    assert 'ioc:artifact-state="malicious"' in row["remove_tags"]
    assert 'whatoblock:verdict="malicious"' in row["remove_tags"]
    assert 'rsit:malicious-code="infected-system"' in row["remove_tags"]
    [text] = rows_of(result, "text")
    assert text["values"] == [
        "136.158.30.165 suspicious until 2026-12-15T01:00:00Z: malicious_earlier, scanning;"
        " earlier c2_download, malicious_behaviour"
    ]


def test_suspicious_exploit_attempt():
    result, _, _ = run("suspicious-exploit-attempt.json", taxonomy_tags="true")
    tags = address_row(result)["tags"]
    assert 'rsit:intrusion-attempts="exploit"' in tags
    assert 'ioc:artifact-state="malicious"' not in tags


def test_suspicious_tor_exit():
    result, _, _ = run("suspicious-tor-exit.json", value="23.191.200.64", taxonomy_tags="true")
    tags = address_row(result)["tags"]
    assert 'tor:tor-relay-type="exit-relay"' in tags
    assert 'whatoblock:reason="tor_exit"' in tags
    assert 'whatoblock:verdict="suspicious"' in tags


def test_ipv6_without_evidence_url():
    result, get, _ = run("suspicious-ipv6.json", value="2605:a140:2087:4287::1", attribute_type="ip-dst")
    assert get.call_args.args[0].endswith("/v1/ip/2605:a140:2087:4287::1")
    assert rows_of(result, "link") == []
    assert address_row(result)["values"] == ["2605:a140:2087:4287::1"]
    assert 'whatoblock:verdict="suspicious"' in address_row(result)["tags"]


@pytest.mark.parametrize(
    "fixture,value,reason",
    [
        ("known-service-allowlisted.json", "1.1.1.1", "allowlisted"),
        ("known-service-web-crawler.json", "66.249.72.33", "web_crawler"),
    ],
)
def test_known_service_suppresses(fixture, value, reason):
    result, _, _ = run(fixture, value=value)
    assert address_row(result)["tags"] == ['whatoblock:verdict="known_service"', f'whatoblock:reason="{reason}"']
    result, _, _ = run(fixture, value=value, taxonomy_tags="true")
    row = address_row(result)
    assert row["tags"] == [
        'whatoblock:verdict="known_service"',
        f'whatoblock:reason="{reason}"',
        'false-positive:risk="high"',
    ]
    assert 'ioc:artifact-state="malicious"' in row["remove_tags"]
    assert 'rsit:information-gathering="scanner"' in row["remove_tags"]


@pytest.mark.parametrize("taxonomy_tags", [None, "true"])
def test_not_seen_keeps_only_its_verdict_tag(taxonomy_tags):
    result, _, _ = run("not-seen.json", value="193.0.14.129", taxonomy_tags=taxonomy_tags)
    assert len(result["results"]) == 1
    row = address_row(result)
    assert row["tags"] == ['whatoblock:verdict="not_seen"']
    assert 'whatoblock:verdict="malicious"' in row["remove_tags"]
    assert ('ioc:artifact-state="malicious"' in row["remove_tags"]) is (taxonomy_tags == "true")


@pytest.mark.parametrize("fixture", sorted(p.name for p in FIXTURES.glob("[!e]*.json")))
@pytest.mark.parametrize("taxonomy_tags", [None, "true"])
def test_every_answer_has_exactly_one_verdict_tag(fixture, taxonomy_tags):
    result, _, _ = run(fixture, taxonomy_tags=taxonomy_tags)
    row = address_row(result)
    assert len(verdict_tags(row)) == 1
    assert set(whatoblock.WHATOBLOCK_TAGS) - set(row["tags"]) <= set(row["remove_tags"])
    assert not set(row["tags"]) & set(row["remove_tags"])


@pytest.mark.parametrize("value", ["false", "0", "", "FALSE", "off"])
def test_taxonomy_tags_off(value):
    result, _, _ = run("malicious-c2-server.json", taxonomy_tags=value)
    assert all(tag.startswith("whatoblock:") for tag in address_row(result)["tags"])


def test_taxonomy_tags_needs_true_or_false():
    with patch.object(whatoblock.requests, "get") as get:
        result = whatoblock.handler(query(taxonomy_tags="maybe"))
    get.assert_not_called()
    assert result == {"error": "Plugin.Enrichment_whatoblock_taxonomy_tags must be true or false."}


def test_taxonomy_holds_every_whatoblock_tag():
    taxonomy = json.loads((Path(__file__).parents[1] / "taxonomy/whatoblock/machinetag.json").read_text())
    tags = {
        f'{taxonomy["namespace"]}:{values["predicate"]}="{entry["value"]}"'
        for values in taxonomy["values"]
        for entry in values["entry"]
    }
    assert tags == whatoblock.WHATOBLOCK_TAGS


def test_address_with_port():
    result, get, _ = run("malicious-c2-server.json", value="222.140.182.96|23", attribute_type="ip-dst|port")
    assert get.call_args.args[0].endswith("/v1/ip/222.140.182.96")
    row = address_row(result)
    assert row["types"] == ["ip-dst|port"] and row["values"] == ["222.140.182.96|23"]


def test_unknown_reason_is_not_tagged():
    record = json.loads((FIXTURES / "suspicious-malicious-earlier.json").read_text())
    record["body"]["reasons"].append("new_reason")
    response = requests.Response()
    response.status_code = 200
    response._content = json.dumps(record["body"]).encode()
    with patch.object(whatoblock.requests, "get", return_value=response):
        result = whatoblock.handler(query(value="136.158.30.165"))
    assert not any("new_reason" in tag for tag in address_row(result)["tags"])
    assert "new_reason" in rows_of(result, "text")[0]["values"][0]


def test_rate_limited_is_retried_once():
    result, get, sleep = run("error-rate-limited.json", "malicious-c2-server.json")
    assert get.call_count == 2
    sleep.assert_called_once_with(1)
    assert address_row(result)["tags"][0] == 'whatoblock:verdict="malicious"'


def test_rate_limited_twice_is_an_error():
    result, get, _ = run("error-rate-limited.json", "error-rate-limited.json")
    assert get.call_count == 2
    assert result == {
        "error": "whatoblock API 429 rate_limited: Too many requests. Try again after the indicated delay."
    }


def test_unavailable_is_retried_when_the_wait_fits_the_timeout():
    result, get, sleep = run("error-unavailable.json", "not-seen.json", value="193.0.14.129")
    assert get.call_count == 2
    sleep.assert_called_once_with(5)
    assert "results" in result


def test_no_retry_beyond_the_misp_timeout():
    result, get, sleep = run("error-unavailable.json", timeout=4)
    assert get.call_count == 1
    sleep.assert_not_called()
    assert result["error"].startswith("whatoblock API 503 unavailable")


@pytest.mark.parametrize(
    "fixture,message",
    [
        ("error-quota-exhausted.json", "whatoblock API 429 quota_exhausted: The lookup allowance is used up."),
        ("error-unauthorized.json", "whatoblock API 401 unauthorized: Valid authentication is required."),
        ("error-invalid-ip.json", "whatoblock API 400 invalid_ip: Send one valid IPv4 or IPv6 address."),
    ],
)
def test_refusals_are_errors_never_clean(fixture, message):
    result, get, sleep = run(fixture)
    assert get.call_count == 1
    sleep.assert_not_called()
    assert set(result) == {"error"}
    assert result["error"].startswith(message)
    assert KEY not in result["error"]


def test_connection_error_is_retried_once():
    with patch.object(whatoblock.requests, "get", side_effect=requests.ConnectionError("reset")) as get:
        result = whatoblock.handler(query())
    assert get.call_count == 2
    assert result == {"error": "whatoblock API not reachable (ConnectionError)"}


def test_answer_without_verdict_is_an_error():
    response = requests.Response()
    response.status_code = 200
    response._content = b"<html>gateway</html>"
    with patch.object(whatoblock.requests, "get", return_value=response):
        assert whatoblock.handler(query()) == {"error": "whatoblock API sent an answer without a verdict"}


@pytest.mark.parametrize(
    "request_body,message",
    [
        ({"ip-src": "1.2.3.4", "config": {}}, "The whatoblock API key is missing"),
        ({"ip-src": "1.2.3.4", "config": {"api_key": "  "}}, "The whatoblock API key is missing"),
        ({"domain": "example.com", "config": {"api_key": KEY}}, "Send an ip-src"),
        ({"ip-src": "1.2.3.999", "config": {"api_key": KEY}}, "Not an IP address: 1.2.3.999"),
        ({"ip-dst": "fe80::1%eth0", "config": {"api_key": KEY}}, "Not an IP address"),
        ({"ip-src|port": "not-an-ip|80", "config": {"api_key": KEY}}, "Not an IP address: not-an-ip"),
    ],
)
def test_bad_input_makes_no_request(request_body, message):
    with patch.object(whatoblock.requests, "get") as get:
        result = whatoblock.handler(json.dumps(request_body))
    get.assert_not_called()
    assert result["error"].startswith(message)
