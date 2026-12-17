import json
from pathlib import Path
from unittest.mock import patch

import pytest
import requests
from requests.structures import CaseInsensitiveDict

import whatoblock_analyzer

FIXTURES = Path(__file__).parent / "fixtures"
KEY = "test-key-0000"


def recorded(name):
    record = json.loads((FIXTURES / name).read_text())
    response = requests.Response()
    response.status_code = record["status"]
    response.headers = CaseInsensitiveDict(record["headers"])
    response._content = json.dumps(record["body"]).encode()
    return response


def job_input(data="222.140.182.96", data_type="ip", key=KEY, tlp=2, pap=2):
    config = {"key": key, "check_tlp": True, "max_tlp": 2, "check_pap": True, "max_pap": 2, "auto_extract": False}
    return {"data": data, "dataType": data_type, "tlp": tlp, "pap": pap, "config": config}


def run_job(tmp_path, *answers, **job):
    (tmp_path / "input").mkdir()
    (tmp_path / "input" / "input.json").write_text(json.dumps(job_input(**job)))
    with (
        patch.object(whatoblock_analyzer.requests, "get", side_effect=[recorded(a) for a in answers]) as get,
        patch.object(whatoblock_analyzer.time, "sleep") as sleep,
    ):
        try:
            whatoblock_analyzer.WhatoblockAnalyzer(str(tmp_path)).run()
            exit_code = 0
        except SystemExit as exc:
            exit_code = exc.code
    output = json.loads((tmp_path / "output" / "output.json").read_text())
    return output, exit_code, get, sleep


def taxonomies(output):
    return [(t["level"], t["namespace"], t["predicate"], t["value"]) for t in output["summary"]["taxonomies"]]


def test_flavor_definition_matches_the_program():
    folder = Path(whatoblock_analyzer.__file__).parent
    flavor = json.loads((folder / "Whatoblock_IPLookup.json").read_text())
    assert flavor["command"] == f"{folder.name}/{Path(whatoblock_analyzer.__file__).name}"
    assert flavor["dataTypeList"] == ["ip"]
    assert [item["name"] for item in flavor["configurationItems"]] == ["key"]
    templates = Path(__file__).parents[1] / "thehive-templates" / "Whatoblock_IPLookup_1_0"
    assert flavor["version"] == "1.0" and (templates / "short.html").is_file() and (templates / "long.html").is_file()


def test_request_sends_the_key_in_a_header(tmp_path):
    _, _, get, _ = run_job(tmp_path, "malicious-c2-server.json")
    (url,), kwargs = get.call_args
    assert url == "https://api.whatoblock.com/v1/ip/222.140.182.96"
    assert kwargs["headers"]["X-API-Key"] == KEY
    assert kwargs["headers"]["User-Agent"] == "whatoblock-cortex/1.0"


def test_malicious_c2_server(tmp_path):
    output, code, _, _ = run_job(tmp_path, "malicious-c2-server.json")
    assert code == 0 and output["success"] is True
    assert taxonomies(output) == [
        ("malicious", "Whatoblock", "verdict", "malicious"),
        ("malicious", "Whatoblock", "score", 88),
        ("malicious", "Whatoblock", "reasons", "c2_server, malicious_behaviour, scanning"),
    ]
    assert output["full"]["valid_until"] == "2027-01-05T02:00:00Z"
    assert output["full"]["evidence_url"] == "https://whatoblock.com/tcp-udp-scanner/ip?q=222.140.182.96"
    assert output["operations"] == []
    # It served its own sample, so the only new observable is the sample hash.
    assert [(a["dataType"], a["data"]) for a in output["artifacts"]] == [
        ("hash", "4293c1d8574dc87c58360d6bac3daa182f64f7785c9d41da5e0741d2b1817fc7")
    ]


def test_suspicious_with_c2_links(tmp_path):
    output, _, _, _ = run_job(tmp_path, "suspicious-malicious-earlier.json", data="136.158.30.165")
    assert taxonomies(output)[0] == ("suspicious", "Whatoblock", "verdict", "suspicious")
    assert {t[0] for t in taxonomies(output)} == {"suspicious"}
    artifacts = [(a["dataType"], a["data"], a["tags"]) for a in output["artifacts"]]
    assert artifacts == [
        ("ip", "45.58.184.12", ["whatoblock:c2-download-source"]),
        ("ip", "172.245.145.169", ["whatoblock:c2-download-source"]),
        ("hash", "2371a00ddd8b0a220b818aaed2cfa0a7453a35662579005113445e686ae23216", ["whatoblock:c2-sample"]),
    ]


@pytest.mark.parametrize(
    "fixture,data,level",
    [
        ("suspicious-tor-exit.json", "23.191.200.64", "suspicious"),
        ("suspicious-ipv6.json", "2605:a140:2087:4287::1", "suspicious"),
        ("known-service-allowlisted.json", "1.1.1.1", "safe"),
        ("known-service-web-crawler.json", "66.249.72.33", "safe"),
        ("not-seen.json", "193.0.14.129", "info"),
    ],
)
def test_level_follows_the_verdict(tmp_path, fixture, data, level):
    output, code, _, _ = run_job(tmp_path, fixture, data=data)
    assert code == 0
    assert {t[0] for t in taxonomies(output)} == {level}


def test_not_seen_has_no_reasons(tmp_path):
    output, _, _, _ = run_job(tmp_path, "not-seen.json", data="193.0.14.129")
    assert taxonomies(output) == [("info", "Whatoblock", "verdict", "not_seen"), ("info", "Whatoblock", "score", 0)]
    assert output["artifacts"] == []


def test_rate_limited_is_retried_once(tmp_path):
    output, code, get, sleep = run_job(tmp_path, "error-rate-limited.json", "malicious-c2-server.json")
    assert code == 0 and output["success"] is True
    assert get.call_count == 2
    sleep.assert_called_once_with(1)


def test_unavailable_is_retried_once(tmp_path):
    output, code, get, sleep = run_job(tmp_path, "error-unavailable.json", "error-unavailable.json")
    assert code == 1 and output["success"] is False
    assert get.call_count == 2
    sleep.assert_called_once_with(5)
    assert output["errorMessage"].startswith("whatoblock API 503 unavailable")


@pytest.mark.parametrize(
    "fixture,message",
    [
        ("error-quota-exhausted.json", "whatoblock API 429 quota_exhausted: The lookup allowance is used up."),
        ("error-unauthorized.json", "whatoblock API 401 unauthorized: Valid authentication is required."),
        ("error-invalid-ip.json", "whatoblock API 400 invalid_ip: Send one valid IPv4 or IPv6 address."),
    ],
)
def test_refusals_fail_the_job(tmp_path, fixture, message):
    output, code, get, sleep = run_job(tmp_path, fixture)
    assert code == 1
    assert output["success"] is False and "summary" not in output
    assert output["errorMessage"].startswith(message)
    assert get.call_count == 1
    sleep.assert_not_called()
    assert KEY not in json.dumps(output)


def test_connection_error_is_retried_once(tmp_path):
    (tmp_path / "input").mkdir()
    (tmp_path / "input" / "input.json").write_text(json.dumps(job_input()))
    analyzer = whatoblock_analyzer.WhatoblockAnalyzer(str(tmp_path))
    with patch.object(whatoblock_analyzer.requests, "get", side_effect=requests.ConnectionError("reset")) as get:
        with pytest.raises(SystemExit):
            analyzer.run()
    assert get.call_count == 2
    output = json.loads((tmp_path / "output" / "output.json").read_text())
    assert output["errorMessage"] == "whatoblock API not reachable (ConnectionError)"


@pytest.mark.parametrize(
    "job,message",
    [
        ({"data": "999.1.1.1"}, "Not a single IP address: 999.1.1.1"),
        ({"data": "1.2.3.0/24"}, "Not a single IP address: 1.2.3.0/24"),
        ({"data": "fe80::1%eth0"}, "Not a single IP address"),
        ({"data_type": "domain", "data": "example.com"}, "Unsupported data type domain"),
        ({"key": ""}, "The whatoblock API key is missing"),
        ({"tlp": 3}, "TLP is higher than allowed."),
    ],
)
def test_bad_input_fails_without_a_request(tmp_path, job, message):
    output, code, get, _ = run_job(tmp_path, **job)
    assert code == 1 and output["success"] is False
    assert output["errorMessage"].startswith(message)
    get.assert_not_called()
