import json
import urllib.error

from conftest import NOW, FakeAPI, batch_of, recorded

import whatoblock_api

SMALL = ["103.174.28.80", "193.0.14.129", "10.1.2.3", "not-an-ip", "103.174.28.80"]


def test_batch_answer_is_keyed_by_the_address_as_sent(make_client):
    client, api = make_client("batch-small.json")
    entries, failure = client.lookup(SMALL)
    assert failure is None
    assert entries["103.174.28.80"]["verdict"] == "suspicious"
    assert entries["193.0.14.129"]["verdict"] == "not_seen"
    assert entries["10.1.2.3"]["reasons"] == ["not_globally_routable"]
    assert entries["not-an-ip"] == {"error": "invalid_ip"}

    request = api.requests[0]
    assert request.full_url == "https://api.whatoblock.com/v1/ip"
    assert request.get_method() == "POST"
    assert request.get_header("X-api-key") == "test-key"
    assert request.get_header("User-agent") == "whatoblock-splunk/test"
    assert request.get_header("Idempotency-key")
    assert json.loads(request.data) == {"ips": SMALL}


def test_addresses_are_split_into_batches(make_client):
    client, api = make_client(
        batch_of("malicious-222.140.182.96.json", "known_service-1.1.1.1.json"),
        batch_of("not_seen-193.0.14.129.json"),
        batch_size=2,
    )
    entries, failure = client.lookup(["222.140.182.96", "1.1.1.1", "193.0.14.129"])
    assert failure is None
    assert [api.sent(0), api.sent(1)] == [["222.140.182.96", "1.1.1.1"], ["193.0.14.129"]]
    assert {a: e["verdict"] for a, e in entries.items()} == {
        "222.140.182.96": "malicious",
        "1.1.1.1": "known_service",
        "193.0.14.129": "not_seen",
    }


def test_requests_are_paced_to_one_a_second(sleeps):
    api_answers = [batch_of("known_service-1.1.1.1.json"), batch_of("not_seen-193.0.14.129.json")]
    client = whatoblock_api.Client(
        "test-key",
        "whatoblock-splunk/test",
        batch_size=1,
        urlopen=FakeAPI(*api_answers),
        sleep=sleeps.append,
        clock=lambda: 50.25,
    )
    client.lookup(["1.1.1.1", "193.0.14.129"])
    assert sleeps == [1.0]


def test_batch_too_large_is_split_to_the_size_the_api_names(make_client):
    addresses = [f"10.0.{i // 256}.{i % 256}" for i in range(1001)]
    empty = {"status": 200, "headers": {}, "body": {"results": []}}
    client, api = make_client("error-413-batch_too_large.json", empty, empty, batch_size=1001)
    _, failure = client.lookup(addresses)
    assert failure is None
    assert [len(api.sent(i)) for i in range(3)] == [1001, 1000, 1]
    assert client.batch_size == 1000


def test_rate_limited_is_retried_once_with_the_same_idempotency_key(make_client, sleeps):
    client, api = make_client("error-429-rate_limited.json", "batch-small.json")
    _, failure = client.lookup(SMALL)
    assert failure is None
    assert sleeps == [1]
    keys = {r.get_header("Idempotency-key") for r in api.requests}
    assert len(api.requests) == 2 and len(keys) == 1


def test_quota_exhausted_is_never_waited_out(make_client, sleeps):
    client, api = make_client("error-429-quota_exhausted.json")
    entries, failure = client.lookup(["193.0.14.129"])
    assert entries == {}
    assert (failure.status, failure.code) == (429, "quota_exhausted")
    assert "2026-12-16T00:00:00Z" in str(failure)
    assert failure.summary == "failed 429 quota_exhausted"
    assert sleeps == [] and len(api.requests) == 1


def test_unavailable_is_retried_once(make_client, sleeps):
    client, _ = make_client("error-503-unavailable.json", "error-503-unavailable.json")
    _, failure = client.lookup(["193.0.14.129"])
    assert failure.code == "unavailable"
    assert sleeps == [30]


def test_dropped_connection_is_retried_once(make_client):
    client, api = make_client(urllib.error.URLError("reset"), "batch-small.json")
    _, failure = client.lookup(SMALL)
    assert failure is None
    assert api.requests[0].get_header("Idempotency-key") == api.requests[1].get_header(
        "Idempotency-key"
    )


def test_failure_keeps_earlier_batches_and_stops(make_client):
    client, api = make_client(
        batch_of("known_service-1.1.1.1.json"), "error-401.json", batch_size=1
    )
    entries, failure = client.lookup(["1.1.1.1", "193.0.14.129", "222.140.182.96"])
    assert list(entries) == ["1.1.1.1"]
    assert failure.summary == "failed 401 unauthorized"
    assert len(api.requests) == 2


def test_refused_entries_are_kept_as_errors(make_client):
    client, _ = make_client("batch-refused-entries.json")
    entries, failure = client.lookup(["103.174.28.80", "193.0.14.129", "10.1.2.3", "198.51.100.7"])
    assert failure is None
    assert entries["193.0.14.129"] == {"ip": "193.0.14.129", "error": "quota_exhausted"}
    assert whatoblock_api.fields(entries["198.51.100.7"]) == {"wtb_status": "unavailable"}


def test_fields_of_a_malicious_answer():
    fields = whatoblock_api.fields(recorded("malicious-222.140.182.96.json")["body"], NOW)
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
        "wtb_asn": 4837,
        "wtb_evidence_url": "https://whatoblock.com/tcp-udp-scanner/ip?q=222.140.182.96",
        "wtb_status": "ok",
    }
    assert set(fields) == set(whatoblock_api.FIELDS)


def test_suspicious_answer_past_its_valid_until_is_expired():
    fields = whatoblock_api.fields(recorded("suspicious-136.158.30.165.json")["body"], NOW)
    assert fields["wtb_verdict"] == "suspicious"
    assert fields["wtb_expired"] == "true"
    assert fields["wtb_earlier_reasons"] == ["c2_download", "malicious_behaviour"]


def test_known_service_has_no_expiry():
    fields = whatoblock_api.fields(recorded("known_service-1.1.1.1.json")["body"], NOW)
    assert fields["wtb_verdict"] == "known_service"
    assert fields["wtb_valid_until"] is None
    assert fields["wtb_expired"] is None


def test_is_address():
    assert whatoblock_api.is_address("2605:a140:2087:4287::1")
    assert not whatoblock_api.is_address("fe80::1%eth0")
    assert not whatoblock_api.is_address("10.0.0.1:443")
    assert not whatoblock_api.is_address("1.2.3.0/24")
