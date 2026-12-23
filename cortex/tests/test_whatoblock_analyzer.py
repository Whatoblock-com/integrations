import copy
import json
import re
import signal
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest
import requests
from requests.structures import CaseInsensitiveDict

import whatoblock_analyzer

FIXTURES = Path(__file__).parent / "fixtures"
KEY = "test-key-0000"
MALICIOUS_IP = "198.51.100.7"


class FakeResponse:
    def __init__(self, status, headers=None, body=b"", chunks=None, error=None):
        self.status_code = status
        self.headers = CaseInsensitiveDict(headers or {})
        self.chunks = chunks if chunks is not None else [body[i : i + 65536] for i in range(0, len(body), 65536)]
        self.error = error

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_content(self, chunk_size=1):
        yield from self.chunks
        if self.error:
            raise self.error


def recorded(name, **changes):
    record = json.loads((FIXTURES / name).read_text())
    body = record["body"]
    body.update(changes)
    return FakeResponse(record["status"], record["headers"], json.dumps(body).encode())


def answer(status=200, body=None, headers=None):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return FakeResponse(status, {"content-type": "application/json", **(headers or {})}, raw)


def job_input(data=MALICIOUS_IP, data_type="ip", key=KEY, tlp=2, pap=2):
    config = {"key": key, "check_tlp": True, "max_tlp": 2, "check_pap": True, "max_pap": 2, "auto_extract": False}
    job = {"data": data, "dataType": data_type, "tlp": tlp, "pap": pap, "config": config}
    return {k: v for k, v in job.items() if v is not None}


def run_job(tmp_path, *answers, **job):
    (tmp_path / "input").mkdir(parents=True)
    (tmp_path / "input" / "input.json").write_text(json.dumps(job_input(**job)))
    with (
        patch.object(whatoblock_analyzer.requests, "get", side_effect=list(answers)) as get,
        patch.object(whatoblock_analyzer.time, "sleep") as sleep,
    ):
        try:
            whatoblock_analyzer.WhatoblockAnalyzer(str(tmp_path)).run()
            exit_code = 0
        except SystemExit as exc:
            exit_code = exc.code
    output = json.loads((tmp_path / "output" / "output.json").read_text())
    assert KEY not in json.dumps(output)
    return output, exit_code, get, sleep


def taxonomies(output):
    return [(t["level"], t["namespace"], t["predicate"], t["value"]) for t in output["summary"]["taxonomies"]]


def test_flavor_definition_matches_the_program():
    folder = Path(whatoblock_analyzer.__file__).parent
    flavor = json.loads((folder / "Whatoblock_IPLookup.json").read_text())
    assert flavor["command"] == f"{folder.name}/{Path(whatoblock_analyzer.__file__).name}"
    assert flavor["dataTypeList"] == ["ip"]
    assert [item["name"] for item in flavor["configurationItems"]] == ["key"]
    assert flavor["config"]["max_tlp"] == 2 and flavor["config"]["max_pap"] == 2
    assert (folder / flavor["service_logo"]["path"]).is_file() and (folder / "LICENSE").is_file()
    assert all((folder / shot["path"]).is_file() for shot in flavor["screenshots"])
    templates = Path(__file__).parents[1] / "thehive-templates" / "Whatoblock_IPLookup_1_0"
    assert flavor["version"] == "1.0" and (templates / "short.html").is_file() and (templates / "long.html").is_file()
    for line in (folder / "requirements.txt").read_text().splitlines():
        assert "==" in line


def test_request_sends_the_key_in_a_header_and_follows_no_redirect(tmp_path):
    _, _, get, _ = run_job(tmp_path, recorded("malicious-c2-server.json"))
    (url,), kwargs = get.call_args
    assert url == "https://api.whatoblock.com/v1/ip/198.51.100.7"
    assert kwargs["headers"]["X-API-Key"] == KEY
    assert kwargs["headers"]["User-Agent"] == "whatoblock-cortex/1.0"
    assert kwargs["allow_redirects"] is False and kwargs["stream"] is True
    assert kwargs["timeout"] == (10, 30)


def test_malicious_c2_server(tmp_path):
    output, code, _, _ = run_job(tmp_path, recorded("malicious-c2-server.json"))
    assert code == 0 and output["success"] is True
    assert taxonomies(output) == [
        ("malicious", "Whatoblock", "verdict", "malicious"),
        ("malicious", "Whatoblock", "score", 88),
        ("malicious", "Whatoblock", "reasons", "c2_server, malicious_behaviour, scanning"),
    ]
    assert output["full"]["valid_until"] == "2027-01-05T02:00:00Z"
    assert output["full"]["evidence_url"] == "https://whatoblock.com/tcp-udp-scanner/ip?q=198.51.100.7"
    assert output["operations"] == []
    assert signal.alarm(0) == 0  # no alarm left behind
    # It served its own sample, so the only new observable is the sample hash.
    assert [(a["dataType"], a["data"]) for a in output["artifacts"]] == [
        ("hash", "a5bb10eb6bdc95823faeb67d6545b23e0f9ab45fc9ec31eba52c13dfaff8ade7")
    ]


def test_suspicious_with_c2_links(tmp_path):
    output, _, _, _ = run_job(tmp_path, recorded("suspicious-malicious-earlier.json"), data="198.51.100.30")
    assert taxonomies(output)[0] == ("suspicious", "Whatoblock", "verdict", "suspicious")
    assert {t[0] for t in taxonomies(output)} == {"suspicious"}
    artifacts = [(a["dataType"], a["data"], a["tags"]) for a in output["artifacts"]]
    assert artifacts == [
        ("ip", "203.0.113.12", ["whatoblock:c2-download-source"]),
        ("ip", "203.0.113.169", ["whatoblock:c2-download-source"]),
        ("hash", "a5bb10eb6bdc95823faeb67d6545b23e0f9ab45fc9ec31eba52c13dfaff8ade7", ["whatoblock:c2-sample"]),
    ]


def test_own_address_is_not_offered_as_a_download_source(tmp_path):
    output, _, _, _ = run_job(tmp_path, recorded("malicious-c2-download.json"), data="198.51.100.8")
    assert [a["data"] for a in output["artifacts"]] == ["203.0.113.81"]


@pytest.mark.parametrize(
    "fixture,data,level",
    [
        ("suspicious-tor-exit.json", "198.51.100.64", "suspicious"),
        ("suspicious-exploit-attempt.json", "198.51.100.39", "suspicious"),
        ("suspicious-ipv6.json", "2001:db8:2087:4287::1", "suspicious"),
        ("known-service-allowlisted.json", "198.51.100.21", "safe"),
        ("known-service-web-crawler.json", "198.51.100.23", "safe"),
        ("not-seen.json", "198.51.100.22", "info"),
    ],
)
def test_level_follows_the_verdict(tmp_path, fixture, data, level):
    output, code, _, _ = run_job(tmp_path, recorded(fixture), data=data)
    assert code == 0
    assert {t[0] for t in taxonomies(output)} == {level}


def test_score_is_left_out_for_known_service_and_not_seen(tmp_path):
    output, _, _, _ = run_job(tmp_path, recorded("known-service-allowlisted.json"), data="198.51.100.21")
    assert taxonomies(output) == [
        ("safe", "Whatoblock", "verdict", "known_service"),
        ("safe", "Whatoblock", "reasons", "scanning_udp, spoofable_only, allowlisted"),
    ]


def test_not_seen_has_only_the_verdict(tmp_path):
    output, _, _, _ = run_job(tmp_path, recorded("not-seen.json"), data="198.51.100.22")
    assert taxonomies(output) == [("info", "Whatoblock", "verdict", "not_seen")]
    assert output["artifacts"] == []


def test_documentation_address_is_sent_and_answered_as_not_routable(tmp_path):
    body = json.loads((FIXTURES / "not-seen.json").read_text())["body"]
    body.update(ip="192.0.2.1", reasons=["not_globally_routable"], evidence_url=None, counted=False)
    output, code, get, _ = run_job(tmp_path, answer(200, body), data="192.0.2.1")
    assert code == 0 and get.call_args.args[0].endswith("/v1/ip/192.0.2.1")
    assert taxonomies(output) == [
        ("info", "Whatoblock", "verdict", "not_seen"),
        ("info", "Whatoblock", "reasons", "not_globally_routable"),
    ]


@pytest.mark.parametrize(
    "data,sent,answered",
    [
        ("::ffff:198.51.100.7", "198.51.100.7", "198.51.100.7"),
        ("2001:DB8:0:0::1", "2001:db8::1", "2001:db8::1"),
        (" 198.51.100.7 ", "198.51.100.7", "198.51.100.7"),
        ("2002:c633:6407::1", "2002:c633:6407::1", "198.51.100.7"),
        ("64:ff9b::c633:6407", "64:ff9b::c633:6407", "198.51.100.7"),
        ("2001:0:c633:6407::39cc:9bf8", "2001:0:c633:6407::39cc:9bf8", "198.51.100.7"),
        ("::198.51.100.7", "::c633:6407", "198.51.100.7"),
    ],
)
def test_address_is_sent_in_canonical_form(tmp_path, data, sent, answered):
    _, code, get, _ = run_job(tmp_path, recorded("malicious-c2-server.json", ip=answered), data=data)
    assert code == 0 and get.call_args.args[0] == "https://api.whatoblock.com/v1/ip/" + sent


@pytest.mark.parametrize(
    "first,headers,wait",
    [
        ("rate_limited", {"retry-after": "1"}, 1),
        ("rate_limited", {}, 1),
        ("unavailable", {"retry-after": "30"}, 30),
        ("service_unavailable", {"retry-after": "30"}, 30),
    ],
)
def test_rate_limit_and_unavailable_are_retried_once_after_retry_after(tmp_path, first, headers, wait):
    status = 429 if first == "rate_limited" else 503
    refusal = answer(status, {"error": first, "code": first, "message": "Try again."}, headers)
    output, code, get, sleep = run_job(tmp_path, refusal, recorded("malicious-c2-server.json"))
    assert code == 0 and output["success"] is True
    assert get.call_count == 2
    sleep.assert_called_once_with(wait)


def test_second_refusal_fails_the_job(tmp_path):
    output, code, get, sleep = run_job(tmp_path, recorded("error-unavailable.json"), recorded("error-unavailable.json"))
    assert code == 1 and output["success"] is False
    assert get.call_count == 2
    sleep.assert_called_once_with(5)
    assert output["errorMessage"].startswith("whatoblock API answered 503 unavailable")


@pytest.mark.parametrize(
    "status,body,headers,message",
    [
        (
            429,
            {"error": "quota_exhausted", "code": "quota_exhausted", "message": "The lookup allowance is used up."},
            {"retry-after": "5"},
            "whatoblock API answered 429 quota_exhausted: The lookup allowance is used up.",
        ),
        (
            429,
            {"error": "rate_limited", "code": "rate_limited", "message": "Too many requests."},
            {"retry-after": "3600"},
            "whatoblock API answered 429 rate_limited: Too many requests.",
        ),
        (503, b"<html>busy</html>", {"content-type": "text/html"}, "whatoblock API answered 503: no JSON body"),
        (502, {"error": "service_unavailable", "code": "service_unavailable", "message": "Down."}, {}, "whatoblock"),
        (504, b"", {}, "whatoblock API answered 504: no JSON body"),
        (500, b"<html>error</html>", {"retry-after": "1"}, "whatoblock API answered 500: no JSON body"),
        (403, {"error": "forbidden", "code": "forbidden", "message": "No access."}, {}, "whatoblock API answered 403"),
        (403, b"<html>challenge</html>", {}, "whatoblock API answered 403: no JSON body"),
        (301, b"", {"location": "https://example.com/"}, "whatoblock API answered 301, a redirect, which is not"),
        (302, b"", {"location": "https://api.whatoblock.com/"}, "whatoblock API answered 302, a redirect"),
        (307, b"", {"location": "http://192.0.2.1/"}, "whatoblock API answered 307, a redirect"),
    ],
)
def test_final_answers_fail_the_job_without_a_retry(tmp_path, status, body, headers, message):
    output, code, get, sleep = run_job(tmp_path, answer(status, body, headers))
    assert code == 1 and output["success"] is False and "summary" not in output
    assert output["errorMessage"].startswith(message)
    assert get.call_count == 1
    sleep.assert_not_called()


@pytest.mark.parametrize(
    "fixture,message",
    [
        ("error-quota-exhausted.json", "whatoblock API answered 429 quota_exhausted: The lookup allowance is used up."),
        ("error-invalid-ip.json", "whatoblock API answered 400 invalid_ip: Send one valid IPv4 or IPv6 address."),
    ],
)
def test_recorded_refusals_fail_the_job(tmp_path, fixture, message):
    output, code, get, sleep = run_job(tmp_path, recorded(fixture))
    assert code == 1 and output["errorMessage"].startswith(message)
    assert get.call_count == 1
    sleep.assert_not_called()


def test_refused_key_says_what_to_do(tmp_path):
    output, code, get, sleep = run_job(tmp_path, recorded("error-unauthorized.json"))
    assert code == 1 and get.call_count == 1
    sleep.assert_not_called()
    assert output["errorMessage"] == (
        "whatoblock API answered 401 unauthorized: Valid authentication is required. Check the key in the analyzer"
        " settings: repeated refused keys can block the client address for a while."
    )
    assert output["input"]["config"]["key"] == "REMOVED"


def test_api_message_is_cut_and_cleaned(tmp_path):
    body = {"error": "forbidden", "code": "forbidden", "message": "line one\nline two\t" + "x" * 500}
    output, _, _, _ = run_job(tmp_path, answer(403, body))
    assert output["errorMessage"].startswith("whatoblock API answered 403 forbidden: line one line two x")
    assert len(output["errorMessage"]) < 360 and "\n" not in output["errorMessage"]


@pytest.mark.parametrize(
    "response,message",
    [
        (answer(200, b"<html>portal</html>"), "whatoblock API answered 200 with a body that is not a JSON object"),
        (answer(200, b'{"ip": "198.51.100.7", "verdict": "mal'), "whatoblock API answered 200 with a body that is not"),
        (answer(200, [1, 2]), "whatoblock API answered 200 with a body that is not a JSON object"),
        (answer(200, b"\xff\xfe"), "whatoblock API answered 200 with a body that is not a JSON object"),
        (answer(200, b"[" * 200000), "whatoblock API answered 200 with a body that is not a JSON object"),
        (answer(200, {"ip": "198.51.100.7"}), "whatoblock API answered 200 with unexpected values in: verdict, score"),
        (FakeResponse(200, {}, chunks=[b" " * 65536] * 33), "whatoblock API answered 200 with a body over 2 MiB"),
        (
            FakeResponse(200, {}, chunks=[b'{"ip": '], error=requests.exceptions.ChunkedEncodingError("cut")),
            "whatoblock API answer 200 broke off before its end (ChunkedEncodingError)",
        ),
    ],
)
def test_unusable_answer_fails_the_job(tmp_path, response, message):
    output, code, get, _ = run_job(tmp_path, response)
    assert code == 1 and output["success"] is False
    assert output["errorMessage"].startswith(message)
    assert get.call_count == 1


class DripResponse(FakeResponse):
    """Sends a byte every half second, as a server can do while each read stays within the read timeout."""

    def iter_content(self, chunk_size=1):
        while True:
            threading.Event().wait(0.5)
            yield b" "


def test_slow_body_is_given_up(tmp_path):
    started = time.monotonic()
    with patch.object(whatoblock_analyzer, "DEADLINE", 1):
        output, code, get, _ = run_job(tmp_path, DripResponse(200, {}))
    assert code == 1 and output["errorMessage"] == "whatoblock API did not send its whole answer within 1 seconds"
    assert time.monotonic() - started < 5 and get.call_count == 1
    assert signal.alarm(0) == 0


@pytest.mark.parametrize(
    "changes,fields",
    [
        ({"score": "88"}, "score"),
        ({"score": 101}, "score"),
        ({"score": True}, "score"),
        ({"verdict": "bad"}, "verdict"),
        ({"verdict": ["malicious"]}, "verdict"),
        ({"verdict": {"a": 1}}, "verdict"),
        ({"reasons": "c2_server"}, "reasons"),
        ({"reasons": [1]}, "reasons"),
        ({"reasons": None}, "reasons"),
        ({"ip": "198.51.100.7/32"}, "ip"),
        ({"earlier_reasons": [None]}, "earlier_reasons"),
        ({"valid_until": "tomorrow"}, "valid_until"),
        ({"valid_until": "2027-01-05T02:00:00"}, "valid_until"),
        ({"first_seen": 1765000000}, "first_seen"),
        ({"evidence_url": "javascript:alert(1)"}, "evidence_url"),
        ({"evidence_url": "http://whatoblock.com/x"}, "evidence_url"),
        ({"asn": {"number": "4837", "name": "x"}}, "asn"),
        ({"asn": 4837}, "asn"),
        ({"country": 1}, "country"),
        ({"hostname": ["a"]}, "hostname"),
        ({"window": "744"}, "window"),
        ({"shared_exit": "no"}, "shared_exit"),
        ({"tags": [{"name": "x"}, "y"]}, "tags"),
        ({"cves": {}}, "cves"),
        ({"ports": None, "known_bots": "x"}, "known_bots"),
        ({"c2": []}, "c2"),
        ({"c2": {"downloads_from": [1], "samples": []}}, "c2"),
        ({"c2": {"downloads_from": ["example.com"], "samples": []}}, "c2"),
        ({"c2": {"downloads_from": [], "samples": [{"sha256": "abc"}]}}, "c2"),
        ({"c2": {"downloads_from": [], "samples": ["abc"]}}, "c2"),
        ({"score": "1", "reasons": "x"}, "score, reasons"),
    ],
)
def test_wrong_field_types_are_reported(tmp_path, changes, fields):
    output, code, _, _ = run_job(tmp_path, recorded("malicious-c2-server.json", **changes))
    assert code == 1 and output["success"] is False
    assert output["errorMessage"] == "whatoblock API answered 200 with unexpected values in: " + fields


def test_null_and_absent_fields_are_accepted(tmp_path):
    record = json.loads((FIXTURES / "malicious-c2-server.json").read_text())["body"]
    body = copy.deepcopy(record)
    nulls = ("country", "asn", "hostname", "usage", "vpn", "c2", "first_seen", "last_seen", "valid_until")
    body.update({name: None for name in nulls}, evidence_url=None, earlier_reasons=None)
    for name in ("window", "tags", "cves", "ports", "known_bots", "known_networks", "shared_exit", "input"):
        body.pop(name, None)
    body["unknown_field"] = {"new": True}
    body["reasons"] = ["c2_server", "a_reason_added_later"]
    output, code, _, _ = run_job(tmp_path, answer(200, body))
    assert code == 0 and output["artifacts"] == []
    assert taxonomies(output)[-1] == ("malicious", "Whatoblock", "reasons", "c2_server, a_reason_added_later")


def test_connect_timeout_is_retried_once(tmp_path):
    timeout = requests.exceptions.ConnectTimeout("no connection")
    output, code, get, sleep = run_job(tmp_path, timeout, timeout)
    assert code == 1 and get.call_count == 2
    sleep.assert_called_once_with(2)
    assert output["errorMessage"] == "whatoblock API not reachable (ConnectTimeout)"


def test_connect_timeout_then_answer(tmp_path):
    timeout = requests.exceptions.ConnectTimeout("no connection")
    output, code, get, _ = run_job(tmp_path, timeout, recorded("malicious-c2-server.json"))
    assert code == 0 and get.call_count == 2


@pytest.mark.parametrize(
    "error,message",
    [
        (requests.exceptions.ReadTimeout("slow"), "whatoblock API did not answer within 30 seconds"),
        (requests.exceptions.ConnectionError("reset"), "whatoblock API not reachable (ConnectionError)"),
        (requests.exceptions.SSLError("bad certificate"), "whatoblock API not reachable (SSLError)"),
        (requests.exceptions.ProxyError("proxy"), "whatoblock API not reachable (ProxyError)"),
    ],
)
def test_other_transport_errors_are_not_retried(tmp_path, error, message):
    # The request may have reached the API and been counted, so it is not sent again.
    output, code, get, sleep = run_job(tmp_path, error)
    assert code == 1 and get.call_count == 1
    sleep.assert_not_called()
    assert output["errorMessage"] == message


@pytest.mark.parametrize(
    "job,message",
    [
        ({"data": "999.1.1.1"}, "Not a single IP address: 999.1.1.1"),
        ({"data": "198.51.100.0/24"}, "Not a single IP address: 198.51.100.0/24"),
        ({"data": "fe80::1%eth0"}, "Not a single IP address"),
        ({"data": "010.1.1.1"}, "Not a single IP address"),
        ({"data": ""}, "Not a single IP address: "),
        ({"data": None}, "Missing data field"),
        ({"data": "10.1.2.3"}, "10.1.2.3 is a private, local or reserved address: nothing was sent"),
        ({"data": "192.168.1.1"}, "192.168.1.1 is a private"),
        ({"data": "127.0.0.1"}, "127.0.0.1 is a private"),
        ({"data": "169.254.1.1"}, "169.254.1.1 is a private"),
        ({"data": "100.64.0.1"}, "100.64.0.1 is a private"),
        ({"data": "224.0.0.1"}, "224.0.0.1 is a private"),
        ({"data": "0.0.0.0"}, "0.0.0.0 is a private"),
        ({"data": "::1"}, "::1 is a private"),
        ({"data": "fe80::1"}, "fe80::1 is a private"),
        ({"data": "fd00::1"}, "fd00::1 is a private"),
        ({"data": "::ffff:10.0.0.1"}, "10.0.0.1 is a private"),
        ({"data": "2002:a00:1::1"}, "2002:a00:1::1 is a private"),
        ({"data": "2002:7f00:1::1"}, "2002:7f00:1::1 is a private"),
        ({"data": "64:ff9b::a00:1"}, "64:ff9b::a00:1 is a private"),
        ({"data": "64:ff9b::127.0.0.1"}, "64:ff9b::7f00:1 is a private"),
        ({"data": "2001:0:4136:e378:8000:63bf:f5ff:fffe"}, "2001:0:4136:e378:8000:63bf:f5ff:fffe is a private"),
        ({"data": "2001::1"}, "2001::1 is a private"),
        ({"data": "::10.0.0.1"}, "::a00:1 is a private"),
        ({"data": "::"}, ":: is a private"),
        ({"data_type": "domain", "data": "example.com"}, "Unsupported data type domain"),
        ({"data_type": None}, "Missing dataType field"),
        ({"key": ""}, "The whatoblock API key is missing"),
        ({"key": None}, "The whatoblock API key is missing"),
        ({"key": "\u201ctest-key\u201d"}, "The whatoblock API key in the analyzer configuration holds characters"),
        ({"key": "test key"}, "The whatoblock API key in the analyzer configuration holds characters"),
        ({"key": "k" * 257}, "The whatoblock API key in the analyzer configuration holds characters"),
        ({"tlp": 3}, "TLP is higher than allowed."),
        ({"pap": 3}, "PAP is higher than allowed."),
        ({"tlp": None}, "The job has no TLP: nothing was sent"),
        ({"pap": None}, "The job has no PAP: nothing was sent"),
    ],
)
def test_bad_input_fails_without_a_request(tmp_path, job, message):
    output, code, get, _ = run_job(tmp_path, **job)
    assert code == 1 and output["success"] is False
    assert output["errorMessage"].startswith(message)
    get.assert_not_called()


def test_long_template_reads_only_checked_fields():
    folder = Path(__file__).parents[1] / "thehive-templates" / "Whatoblock_IPLookup_1_0"
    fields = set(re.findall(r"content\.([A-Za-z0-9_]+)", (folder / "long.html").read_text()))
    checked = whatoblock_analyzer.REQUIRED.keys() | whatoblock_analyzer.OPTIONAL.keys()
    assert fields - {"errorMessage"} <= checked


def test_both_attempts_carry_the_same_idempotency_key(tmp_path):
    refusal = answer(503, {"error": "unavailable", "code": "unavailable", "message": "Busy."}, {"retry-after": "30"})
    _, code, get, _ = run_job(tmp_path, refusal, recorded("malicious-c2-server.json"))
    keys = [c.kwargs["headers"]["Idempotency-Key"] for c in get.call_args_list]
    assert code == 0 and len(keys) == 2 and keys[0] == keys[1]
    assert re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", keys[0])


def test_each_job_has_its_own_idempotency_key(tmp_path):
    _, _, first, _ = run_job(tmp_path / "a", recorded("malicious-c2-server.json"))
    _, _, second, _ = run_job(tmp_path / "b", recorded("malicious-c2-server.json"))
    assert first.call_args.kwargs["headers"]["Idempotency-Key"] != second.call_args.kwargs["headers"]["Idempotency-Key"]


def test_answer_for_another_address_fails_the_job(tmp_path):
    output, code, _, _ = run_job(tmp_path, recorded("malicious-c2-server.json", ip="203.0.113.250"))
    assert code == 1 and output["success"] is False and "summary" not in output
    assert output["errorMessage"] == "whatoblock API answered for another address: 203.0.113.250"


def test_answer_ip_is_compared_as_an_address(tmp_path):
    # The API could write an IPv6 address in another valid form than Python does.
    response = recorded("malicious-c2-server.json", ip="2001:db8::1:1:1:1:1")
    output, code, _, _ = run_job(tmp_path, response, data="2001:db8:0:1:1:1:1:1")
    assert code == 0 and output["success"] is True


def test_value_nested_too_deep_fails_the_job(tmp_path):
    # Python's parser can take nesting that its writer then refuses, so the parsed answer is built here.
    body = json.loads((FIXTURES / "malicious-c2-server.json").read_text())["body"]
    deep = []
    for _ in range(100000):
        deep = [deep]
    body["sent"] = {"paths": deep}
    with patch.object(whatoblock_analyzer, "parse_json", return_value=body):
        output, code, _, _ = run_job(tmp_path, answer(200, b"{}"))
    assert code == 1 and output["success"] is False
    assert output["errorMessage"] == "whatoblock API answered 200 with values that cannot be written to the report"
