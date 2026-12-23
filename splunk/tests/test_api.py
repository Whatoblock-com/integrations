import copy
import http.client
import http.server
import json
import re
import ssl
import threading
import urllib.error
import urllib.request

import pytest
from conftest import NOW, FakeAPI, answer, batch_of, recorded

import whatoblock_api

SMALL = ["198.51.100.40", "203.0.113.129", "10.1.2.3", "not-an-ip", "198.51.100.40"]
MALICIOUS = "malicious-198.51.100.10.json"
KNOWN = "known_service-198.51.100.53.json"
NOT_SEEN = "not_seen-203.0.113.129.json"
IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def error(status, code, message="", **headers):
    return answer(status, {"error": code, "code": code, "message": message}, **headers)


def test_batch_answer_is_keyed_by_the_address_as_sent(make_client):
    client, api = make_client("batch-small.json")
    entries, failure = client.lookup(SMALL)
    assert failure is None
    assert entries["198.51.100.40"]["verdict"] == "suspicious"
    assert entries["203.0.113.129"]["verdict"] == "not_seen"
    assert entries["10.1.2.3"]["reasons"] == ["not_globally_routable"]
    assert entries["not-an-ip"] == {"error": "invalid_ip"}

    request = api.requests[0]
    assert request.full_url == "https://api.whatoblock.com/v1/ip"
    assert request.get_method() == "POST"
    assert request.get_header("X-api-key") == "test-key"
    assert request.get_header("User-agent") == "whatoblock-splunk/test"
    assert request.get_header("Content-type") == "application/json"
    assert IDEMPOTENCY_KEY.match(request.get_header("Idempotency-key"))
    assert "test-key" not in request.full_url
    assert json.loads(request.data) == {"ips": SMALL}


def test_addresses_are_split_into_batches(make_client):
    client, api = make_client(batch_of(MALICIOUS, KNOWN), batch_of(NOT_SEEN), batch_size=2)
    entries, failure = client.lookup(["198.51.100.10", "198.51.100.53", "203.0.113.129"])
    assert failure is None
    assert [api.sent(0), api.sent(1)] == [["198.51.100.10", "198.51.100.53"], ["203.0.113.129"]]
    assert {a: e["verdict"] for a, e in entries.items()} == {
        "198.51.100.10": "malicious",
        "198.51.100.53": "known_service",
        "203.0.113.129": "not_seen",
    }
    keys = [r.get_header("Idempotency-key") for r in api.requests]
    assert len(set(keys)) == 2


def test_requests_are_paced_to_one_a_second(sleeps):
    client = whatoblock_api.Client(
        "test-key",
        "whatoblock-splunk/test",
        batch_size=1,
        urlopen=FakeAPI(batch_of(KNOWN), batch_of(NOT_SEEN)),
        sleep=sleeps.append,
        clock=lambda: 50.25,
    )
    client.lookup(["198.51.100.53", "203.0.113.129"])
    assert sleeps == [1.0]


def test_batch_size_is_kept_between_1_and_1000():
    assert whatoblock_api.Client("k", "ua", batch_size=5000, urlopen=FakeAPI()).batch_size == 1000
    assert whatoblock_api.Client("k", "ua", batch_size=0, urlopen=FakeAPI()).batch_size == 1


def test_batch_too_large_is_split_to_the_size_the_api_names(make_client):
    addresses = [f"198.51.{i // 256}.{i % 256}" for i in range(1001)]
    empty = {"status": 200, "headers": {}, "body": {"results": []}}
    client, api = make_client("error-413-batch_too_large.json", empty, empty, batch_size=1000)
    client.batch_size = 1001
    _, failure = client.lookup(addresses)
    assert failure is None
    assert [len(api.sent(i)) for i in range(3)] == [1001, 1000, 1]
    assert client.batch_size == 1000


def test_batch_too_large_without_a_number_is_halved(make_client):
    empty = {"status": 200, "headers": {}, "body": {"results": []}}
    too_large = error(413, "batch_too_large", "The request body is too large (at most 64 KiB).")
    client, api = make_client(too_large, too_large, empty, empty, empty, empty, batch_size=8)
    addresses = [f"198.51.100.{i}" for i in range(8)]
    # "at most 64 KiB" names no address count below 8, so the batch is halved.
    _, failure = client.lookup(addresses)
    assert failure is None
    assert [len(api.sent(i)) for i in range(len(api.requests))] == [8, 4, 2, 2, 2, 2]


def test_batch_too_large_for_one_address_is_a_failure(make_client):
    client, api = make_client(error(413, "batch_too_large", "Send at most 0 addresses."))
    _, failure = client.lookup(["198.51.100.10"])
    assert failure.summary == "failed 413 batch_too_large"
    assert len(api.requests) == 1


def test_rate_limited_is_retried_once_with_the_same_idempotency_key(make_client, sleeps):
    client, api = make_client("error-429-rate_limited.json", "batch-small.json")
    _, failure = client.lookup(SMALL)
    assert failure is None
    assert sleeps == [1]
    keys = {r.get_header("Idempotency-key") for r in api.requests}
    assert len(api.requests) == 2 and len(keys) == 1


def test_rate_limited_without_retry_after_waits_one_second(make_client, sleeps):
    client, api = make_client(answer(429, b"<html>Too Many Requests</html>"), "batch-small.json")
    _, failure = client.lookup(SMALL)
    assert failure is None
    assert sleeps == [1]


def test_rate_limited_twice_gives_up(make_client, sleeps):
    limited = error(429, "rate_limited", **{"Retry-After": "2"})
    client, api = make_client(limited, limited)
    _, failure = client.lookup(["198.51.100.10"])
    assert failure.summary == "failed 429 rate_limited"
    assert sleeps == [2] and len(api.requests) == 2


def test_long_retry_after_is_not_waited_out(make_client, sleeps):
    client, api = make_client(error(429, "rate_limited", **{"Retry-After": "3600"}))
    _, failure = client.lookup(["198.51.100.10"])
    assert failure.code == "rate_limited"
    assert sleeps == [] and len(api.requests) == 1


def test_quota_exhausted_is_never_waited_out_and_holds_the_key(make_client, sleeps, holds):
    client, api = make_client("error-429-quota_exhausted.json")
    entries, failure = client.lookup(["203.0.113.129"])
    assert entries == {}
    assert (failure.status, failure.code) == (429, "quota_exhausted")
    assert "2026-12-16T00:00:00Z" in str(failure)
    assert failure.summary == "failed 429 quota_exhausted"
    assert sleeps == [] and len(api.requests) == 1

    # A later search with the same key sends nothing until the hold ends.
    again, api2 = make_client()
    _, failure = again.lookup(["203.0.113.129"])
    assert failure.summary == "failed 429 quota_exhausted"
    assert "no request until" in failure.message
    assert api2.requests == []
    # Another key is sent at once.
    other, api3 = make_client(batch_of(NOT_SEEN), api_key="other-key")
    assert other.lookup(["203.0.113.129"])[1] is None
    assert len(api3.requests) == 1


def test_quota_hold_ends_after_retry_after(holds, monkeypatch):
    holds.set("k", 429, "quota_exhausted", 120)
    status, code, until = holds.get("k")
    assert (status, code) == (429, "quota_exhausted")
    monkeypatch.setattr(holds, "_clock", lambda: until + 1)
    assert holds.get("k") is None


@pytest.mark.parametrize("body", [b'{"error":"unauthorized","code":"unauthorized"}', b"", b"<h1>"])
def test_unauthorized_holds_the_key_for_five_minutes(make_client, holds, body):
    client, api = make_client(answer(401, body))
    _, failure = client.lookup(["198.51.100.10"])
    assert failure.summary == "failed 401 unauthorized"
    status, code, until = holds.get("test-key")
    assert until - holds._clock() == pytest.approx(300, abs=5)
    again, api2 = make_client()
    assert again.lookup(["198.51.100.10"])[1].summary == "failed 401 unauthorized"
    assert api2.requests == []


@pytest.mark.parametrize(
    "refusal",
    [
        error(403, "forbidden"),
        error(403, "access_denied"),
        answer(403, b"<html>Attention Required</html>"),
        error(400, "invalid_request"),
        error(404, "not_found"),
        error(405, "method_not_allowed"),
        error(409, "idempotency_conflict"),
        error(414, "invalid_request"),
    ],
)
def test_final_refusals_are_not_retried(make_client, sleeps, refusal):
    client, api = make_client(refusal)
    _, failure = client.lookup(["198.51.100.10"])
    assert failure.status == refusal["status"]
    assert len(api.requests) == 1 and sleeps == []


def test_unavailable_with_retry_after_is_retried_once(make_client, sleeps):
    client, api = make_client("error-503-unavailable.json", "error-503-unavailable.json")
    _, failure = client.lookup(["203.0.113.129"])
    assert failure.summary == "failed 503 unavailable"
    assert sleeps == [30] and len(api.requests) == 2


@pytest.mark.parametrize(
    "refusal",
    [
        error(503, "unavailable"),
        error(502, "service_unavailable"),
        error(504, "service_unavailable"),
        answer(502, b"<html>Bad gateway</html>"),
        answer(522, b""),
        answer(500, b"<html>Internal Server Error</html>"),
    ],
)
def test_server_errors_without_retry_after_are_not_retried(make_client, sleeps, refusal):
    client, api = make_client(refusal)
    _, failure = client.lookup(["198.51.100.10"])
    assert failure.status == refusal["status"]
    assert failure.code in ("unavailable", "service_unavailable")
    assert len(api.requests) == 1 and sleeps == []


def test_dropped_connection_is_retried_once_with_the_same_key(make_client):
    client, api = make_client(urllib.error.URLError(ConnectionResetError()), "batch-small.json")
    _, failure = client.lookup(SMALL)
    assert failure is None
    keys = {r.get_header("Idempotency-key") for r in api.requests}
    assert len(api.requests) == 2 and len(keys) == 1


def test_network_failure_twice_is_reported(make_client):
    client, api = make_client(TimeoutError("timed out"), urllib.error.URLError("timed out"))
    _, failure = client.lookup(["198.51.100.10"])
    assert failure.summary == "failed network"
    assert failure.message == "no answer in time"


def test_certificate_failure_is_not_retried(make_client):
    tls = urllib.error.URLError(ssl.SSLCertVerificationError("certificate verify failed"))
    client, api = make_client(tls)
    _, failure = client.lookup(["198.51.100.10"])
    assert failure.summary == "failed tls"
    assert len(api.requests) == 1


@pytest.mark.parametrize(
    "raw",
    [
        b'{"results": [',
        b"<html>ok</html>",
        b"",
        b"[]",
        b'{"results": {}}',
        b'{"results": [], "errors": {}}',
    ],
)
def test_malformed_answer_is_reported(make_client, raw):
    client, api = make_client(answer(200, raw))
    entries, failure = client.lookup(["198.51.100.10"])
    assert entries == {}
    assert failure.summary == "failed 200 bad_response"
    assert len(api.requests) == 1


def test_answer_cut_off_twice_is_reported(make_client):
    whole = json.dumps({"results": []}).encode()
    cut = answer(200, whole[:5], **{"Content-Length": str(len(whole))})
    client, api = make_client(cut, http.client.IncompleteRead(b'{"res', 1000))
    _, failure = client.lookup(["198.51.100.10"])
    assert failure.summary == "failed 200 bad_response"
    assert failure.message == "the answer was cut off"
    keys = {r.get_header("Idempotency-key") for r in api.requests}
    assert len(api.requests) == 2 and len(keys) == 1


def test_answer_cut_off_once_is_replayed_with_the_same_key(make_client):
    whole = json.dumps(batch_of(KNOWN)["body"]).encode()
    cut = answer(200, whole[:100], **{"Content-Length": str(len(whole))})
    client, api = make_client(cut, batch_of(KNOWN))
    entries, failure = client.lookup(["198.51.100.53"])
    assert failure is None
    assert entries["198.51.100.53"]["verdict"] == "known_service"
    keys = {r.get_header("Idempotency-key") for r in api.requests}
    assert len(api.requests) == 2 and len(keys) == 1


@pytest.mark.parametrize("status, raw", [(200, b"[" * 100000), (503, b"[" * 20000)])
def test_deeply_nested_json_is_a_clean_failure(make_client, status, raw):
    # Deep nesting that never closes is not JSON: a clean failure, not a traceback.
    client, api = make_client(answer(status, raw))
    _, failure = client.lookup(["198.51.100.10"])
    expected = "failed 200 bad_response" if status == 200 else "failed 503 unavailable"
    assert failure.summary == expected
    assert len(api.requests) == 1


@pytest.mark.parametrize("status", [200, 503])
def test_json_nested_too_deep_to_read_is_a_clean_failure(make_client, monkeypatch, status):
    raw = b'{"results": [], "nested": "too deep"}'
    real_loads = json.loads

    def loads(text, *args, **kwargs):
        if text == raw:
            raise RecursionError
        return real_loads(text, *args, **kwargs)

    monkeypatch.setattr(whatoblock_api.json, "loads", loads)
    client, api = make_client(answer(status, raw))
    _, failure = client.lookup(["198.51.100.10"])
    expected = "failed 200 bad_response" if status == 200 else "failed 503 unavailable"
    assert failure.summary == expected
    assert len(api.requests) == 1


def test_deeply_nested_answer_is_read_or_a_clean_failure(make_client):
    # Python 3.14 and later read this depth, older versions stop with RecursionError.
    raw = b'{"results": [], "x": ' + b"[" * 100000 + b"]" * 100000 + b"}"
    client, api = make_client(answer(200, raw))
    entries, failure = client.lookup(["198.51.100.10"])
    if failure is None:
        assert "verdict" not in entries.get("198.51.100.10", {})
    else:
        assert failure.summary == "failed 200 bad_response"
    assert len(api.requests) == 1


def test_answer_larger_than_the_cap_is_refused(make_client, monkeypatch):
    monkeypatch.setattr(whatoblock_api, "MAX_ANSWER_BYTES", 1000)
    big = json.dumps({"results": [], "pad": "x" * 5000}).encode()
    client, _ = make_client(answer(200, big), answer(200, big, **{"Content-Length": str(len(big))}))
    assert client.lookup(["198.51.100.10"])[1].message == "the answer is too large"
    client._holds = whatoblock_api.Holds()
    assert client.lookup(["198.51.100.10"])[1].message == "the answer is too large"


INVALID = {
    "verdict": ["evil", 1, None],
    "score": ["88", 101, -1, True, None, 1.5],
    "reasons": ["c2_server", [1], None, {}],
    "earlier_reasons": ["c2_server", [None], None],
    "valid_until": [17, "tomorrow", "2027-01-05T02:00:00", []],
    "last_seen": [17, "yesterday", {}],
    "shared_exit": ["yes", 1, None],
    "country": [17, ["CN"], {}],
    "asn": [64499, "AS64499", {"number": "64499"}, {"number": True}],
    "evidence_url": [17, "javascript:alert(1)", "http://whatoblock.com/", []],
}


@pytest.mark.parametrize("field, value", [(f, v) for f, values in INVALID.items() for v in values])
def test_entry_with_a_wrong_type_has_no_verdict(make_client, field, value):
    body = copy.deepcopy(recorded(MALICIOUS)["body"])
    body[field] = value
    client, api = make_client(answer(200, {"results": [body]}))
    entries, failure = client.lookup(["198.51.100.10"])
    assert failure is None
    assert entries["198.51.100.10"] == {"error": "bad_response"}
    assert whatoblock_api.fields(entries["198.51.100.10"]) == {"wtb_status": "bad_response"}
    assert len(api.requests) == 1


def test_malicious_without_valid_until_has_no_verdict(make_client):
    body = dict(recorded(MALICIOUS)["body"], valid_until=None)
    client, _ = make_client(answer(200, {"results": [body]}))
    assert client.lookup(["198.51.100.10"])[0]["198.51.100.10"] == {"error": "bad_response"}


def test_unknown_reasons_and_extra_fields_are_accepted(make_client):
    body = dict(recorded(MALICIOUS)["body"], reasons=["c2_server", "brand_new_reason"], extra=1)
    client, _ = make_client(answer(200, {"results": [body]}))
    entry = client.lookup(["198.51.100.10"])[0]["198.51.100.10"]
    assert whatoblock_api.fields(entry, NOW)["wtb_reasons"] == ["c2_server", "brand_new_reason"]


def test_results_are_mapped_by_input_then_ip(make_client):
    answered = dict(recorded(KNOWN)["body"], input="198.051.100.53")
    other = recorded(NOT_SEEN)["body"]
    stray = dict(recorded(MALICIOUS)["body"], ip="192.0.2.99")
    body = {"results": [answered, other, stray, "junk", {"ip": 5}], "errors": [], "duplicates": []}
    client, _ = make_client(answer(200, body))
    entries, failure = client.lookup(["198.051.100.53", "203.0.113.129"])
    assert failure is None
    assert set(entries) == {"198.051.100.53", "203.0.113.129"}
    assert entries["198.051.100.53"]["verdict"] == "known_service"


@pytest.mark.parametrize("ip", [["198.51.100.53"], {"a": 1}, 5, None])
def test_duplicate_with_a_wrong_ip_type_is_ignored(make_client, ip):
    body = {
        "results": [recorded(KNOWN)["body"]],
        "duplicates": [{"index": 1, "input": "198.51.100.053", "ip": ip}],
    }
    client, _ = make_client(answer(200, body))
    entries, failure = client.lookup(["198.51.100.53", "198.51.100.053"])
    assert failure is None
    assert "198.51.100.053" not in entries


def test_errors_and_duplicates_are_mapped_by_index(make_client):
    body = {
        "results": [recorded(KNOWN)["body"]],
        "errors": [{"index": 1, "input": "x" * 64, "error": "invalid_ip"}, {"index": 9}, "junk"],
        "duplicates": [{"index": 2, "input": "198.51.100.053", "ip": "198.51.100.53"}],
        "counted": 1,
    }
    client, _ = make_client(answer(200, body))
    batch = ["198.51.100.53", "y" * 80, "198.51.100.053"]
    entries, _ = client.lookup(batch)
    assert entries["y" * 80] == {"error": "invalid_ip"}
    assert entries["198.51.100.053"]["verdict"] == "known_service"


def test_all_invalid_batch_is_an_empty_answer(make_client):
    body = {"results": [], "errors": [{"index": 0, "input": "x", "error": "invalid_ip"}]}
    client, _ = make_client(answer(200, body))
    entries, failure = client.lookup(["x"])
    assert failure is None and entries == {"x": {"error": "invalid_ip"}}


def test_refused_entries_are_kept_as_errors(make_client):
    client, _ = make_client("batch-refused-entries.json")
    entries, failure = client.lookup(["198.51.100.40", "203.0.113.129", "10.1.2.3", "198.51.100.7"])
    assert failure is None
    assert entries["203.0.113.129"] == {"error": "quota_exhausted"}
    assert whatoblock_api.fields(entries["198.51.100.7"]) == {"wtb_status": "unavailable"}


@pytest.mark.parametrize("reset_in, held", [(120, 120), (7200, 900), (None, 900), (-5, 1)])
def test_quota_exhausted_entries_stop_the_next_batch(make_client, holds, reset_in, held):
    refused = recorded("batch-refused-entries.json")
    headers = {}
    if reset_in is not None:
        headers["X-RateLimit-Reset"] = str(int(holds.now()) + reset_in)
    client, api = make_client(answer(200, refused["body"], **headers), batch_size=4)
    batch = ["198.51.100.40", "203.0.113.129", "10.1.2.3", "198.51.100.7"]
    entries, failure = client.lookup(batch + ["198.51.100.10"])
    assert len(api.requests) == 1
    assert failure.summary == "failed 429 quota_exhausted"
    assert "198.51.100.10" not in entries
    _, code, until = holds.get("test-key")
    assert code == "quota_exhausted"
    assert until - holds.now() == pytest.approx(held, abs=2)


def test_failure_keeps_earlier_batches_and_stops(make_client):
    client, api = make_client(batch_of(KNOWN), "error-401.json", batch_size=1)
    entries, failure = client.lookup(["198.51.100.53", "203.0.113.129", "198.51.100.10"])
    assert list(entries) == ["198.51.100.53"]
    assert failure.summary == "failed 401 unauthorized"
    assert len(api.requests) == 2


def test_plain_http_is_refused():
    with pytest.raises(ValueError):
        whatoblock_api.Client("k", "ua", base_url="http://api.whatoblock.com")


def test_check_sends_head_for_a_documentation_address(make_client):
    headers = {"X-RateLimit-Remaining": "20"}
    client, api = make_client(answer(200, b"", **headers))
    assert client.check()["X-RateLimit-Remaining"] == "20"
    request = api.requests[0]
    assert request.get_method() == "HEAD"
    assert request.full_url == "https://api.whatoblock.com/v1/ip/192.0.2.1"


def test_check_with_a_refused_key_holds_it(make_client):
    client, api = make_client(answer(401, b""))
    with pytest.raises(whatoblock_api.LookupFailed) as failed:
        client.check()
    assert failed.value.summary == "failed 401 unauthorized"
    again, api2 = make_client()
    with pytest.raises(whatoblock_api.LookupFailed):
        again.check()
    assert api2.requests == []


class _Redirects(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *args):
        pass


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirects_are_not_followed(status, monkeypatch):
    server = http.server.HTTPServer(("127.0.0.1", 0), _Redirects)
    _Redirects.seen = []
    monkeypatch.setattr(_Redirects, "do_POST", _redirect_with(status), raising=False)
    threading.Thread(target=server.handle_request, daemon=True).start()
    request = urllib.request.Request(
        f"http://127.0.0.1:{server.server_port}/v1/ip",
        data=b'{"ips": []}',
        headers={"X-API-Key": "secret"},
        method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as refused:
        whatoblock_api._opener()(request, timeout=5)
    server.server_close()
    assert refused.value.code == status
    assert _Redirects.seen == [("/v1/ip", "secret")]


def _redirect_with(status):
    def do_post(self):
        self.seen.append((self.path, self.headers.get("X-API-Key")))
        self.send_response(status)
        self.send_header("Location", "https://evil.example/stolen")
        self.send_header("Content-Length", "0")
        self.end_headers()

    return do_post


def test_redirect_is_reported_without_retry(make_client):
    client, api = make_client(answer(302, b"", Location="https://evil.example/"))
    _, failure = client.lookup(["198.51.100.10"])
    assert failure.summary == "failed 302 redirect"
    assert len(api.requests) == 1


def test_fields_of_a_malicious_answer():
    fields = whatoblock_api.fields(recorded(MALICIOUS)["body"], NOW)
    assert fields == {
        "wtb_verdict": "malicious",
        "wtb_score": 88,
        "wtb_reasons": ["c2_server", "malicious_behaviour", "scanning"],
        "wtb_earlier_reasons": [],
        "wtb_last_seen": "2026-12-07T03:00:00Z",
        "wtb_valid_until": "2027-01-05T02:00:00Z",
        "wtb_expired": "false",
        "wtb_shared_exit": "false",
        "wtb_country": "CN",
        "wtb_asn": 64499,
        "wtb_evidence_url": "https://whatoblock.com/tcp-udp-scanner/ip?q=198.51.100.10",
        "wtb_status": "ok",
    }
    assert set(fields) == set(whatoblock_api.FIELDS)


def test_suspicious_answer_past_its_valid_until_is_expired():
    fields = whatoblock_api.fields(recorded("suspicious-203.0.113.20.json")["body"], NOW)
    assert fields["wtb_verdict"] == "suspicious"
    assert fields["wtb_expired"] == "true"
    assert fields["wtb_earlier_reasons"] == ["c2_download", "malicious_behaviour"]


def test_known_service_has_no_expiry():
    fields = whatoblock_api.fields(recorded(KNOWN)["body"], NOW)
    assert fields["wtb_verdict"] == "known_service"
    assert fields["wtb_valid_until"] is None
    assert fields["wtb_expired"] is None


def test_ipv6_answer_has_no_evidence_url():
    fields = whatoblock_api.fields(recorded("suspicious-2001-db8-4287--1.json")["body"], NOW)
    assert fields["wtb_verdict"] == "suspicious"
    assert fields["wtb_evidence_url"] is None


@pytest.mark.parametrize(
    "value, address",
    [
        ("192.0.2.1", "192.0.2.1"),
        ("2001:DB8:0:0::1", "2001:db8::1"),
        ("::ffff:198.51.100.7", "198.51.100.7"),
        ("::FFFF:c633:6407", "198.51.100.7"),
        # NAT64, 6to4 and Teredo carry an IPv4 address: the API looks that one up.
        ("64:ff9b::c633:6407", "198.51.100.7"),
        ("2002:c633:6407::1", "198.51.100.7"),
        ("2001:0:4136:e378:8000:63bf:39cc:9bf8", "198.51.100.7"),
        # IPv4 compatible and local use NAT64 stay IPv6.
        ("::198.51.100.7", "::c633:6407"),
        ("64:ff9b:1::c633:6407", "64:ff9b:1::c633:6407"),
        ("fe80::1%eth0", None),
        ("198.51.100.0/24", None),
        ("198.51.100.7:443", None),
        ("198.051.100.7", None),
        (" 198.51.100.7", None),
        ("", None),
        ("a" * 50, None),
        (None, None),
    ],
)
def test_canonical(value, address):
    assert whatoblock_api.canonical(value) == address


# Each block of the API's routable rules, both ways. Checked against the API on 23 December 2026
# for the first networks: not_globally_routable and not counted.
NOT_ROUTABLE = [
    "0.0.0.0",
    "0.1.2.3",
    "10.1.2.3",
    "100.64.1.2",
    "127.0.0.2",
    "169.254.1.2",
    "172.16.1.2",
    "192.0.0.1",
    "192.0.0.8",
    "192.0.0.170",
    "192.0.2.7",
    "192.168.1.2",
    "198.18.0.7",
    "198.51.100.7",
    "203.0.113.7",
    "224.0.0.7",
    "240.0.0.7",
    "255.255.255.255",
    "::",
    "::1",
    "::10.0.0.1",
    "::c633:6407",
    "64:ff9b:1::1",
    "100::1",
    "100:0:0:1::1",
    "5f00::1",
    "fc00::1",
    "fd00::7",
    "fe80::7",
    "fec0::1",
    "ff02::7",
    "4000::1",
    "2001:2::7",
    "2001:10::1",
    "2001:100::1",
    "2001:1::4",
    "2001:db8::7",
    "3fff::7",
    # IPv4 inside NAT64, 6to4 and Teredo.
    "64:ff9b::a00:1",
    "64:ff9b::7f00:1",
    "2002:a00:1::1",
    "2002:7f00:1::1",
    "2002:c000:207::",
    "2001:0:4136:e378:8000:63bf:f5ff:fffe",
    "2001::1",
]
ROUTABLE = [
    "192.0.0.9",
    "192.0.0.10",
    "192.88.99.1",
    "192.31.196.1",
    "2000::1",
    "2001:1::1",
    "2001:1::2",
    "2001:1::3",
    "2001:3::1",
    "2001:4:112::1",
    "2001:20::1",
    "2001:30::1",
    "3ffe::1",
    "64:ff9b::c000:9",
    "2002:c000:9::1",
    "2001:0:4136:e378:8000:63bf:3fff:fff5",
]


@pytest.mark.parametrize("value", NOT_ROUTABLE)
def test_not_routable_addresses_are_answered_locally(value, monkeypatch):
    monkeypatch.undo()
    assert whatoblock_api.is_local(whatoblock_api.canonical(value))


@pytest.mark.parametrize("value", ROUTABLE)
def test_routable_addresses_are_looked_up(value, monkeypatch):
    monkeypatch.undo()
    assert not whatoblock_api.is_local(whatoblock_api.canonical(value))


@pytest.mark.parametrize("key", ["", "a b", "abc\n", "k\u201c", "x" * 257, None])
def test_invalid_keys(key):
    assert not whatoblock_api.valid_key(key)


def test_holds_survive_a_broken_or_missing_file(tmp_path):
    path = tmp_path / "var" / "holds.json"
    holds = whatoblock_api.Holds(str(path))
    assert holds.get("k") is None
    path.parent.mkdir()
    path.write_text("{not json")
    assert holds.get("k") is None
    holds.set("secret-key-value", 401, "unauthorized", 300)
    assert holds.get("secret-key-value")[:2] == (401, "unauthorized")
    assert "secret-key-value" not in path.read_text()
    # A folder that cannot be written means no hold, not a failed search.
    blocked = whatoblock_api.Holds(str(tmp_path / "file" / "sub" / "holds.json"))
    (tmp_path / "file").write_text("")
    blocked.set("k", 401, "unauthorized", 300)
    assert blocked.get("k") is None
