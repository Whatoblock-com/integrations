import json

import pytest
import requests
import responses

from whatoblock_elastic.api import Client

URL = "https://api.whatoblock.com/v1/ip"
RATE_LIMITED = {
    "error": "rate_limited",
    "code": "rate_limited",
    "message": "Too many requests. Try again after the indicated delay.",
}
QUOTA = {
    "error": "quota_exhausted",
    "code": "quota_exhausted",
    "message": "The lookup allowance is used up. It resets at 2026-12-16T00:00:00Z.",
}


@pytest.fixture
def api():
    with responses.RequestsMock() as mock:
        yield mock


def test_batch_splits_answers_and_unchecked(api, fixture):
    api.post(URL, json=fixture("batch.json"))
    result = Client("k").lookup(["222.140.182.96", "1.1.1.1", "not-an-ip"])
    assert result.answers["222.140.182.96"]["verdict"] == "malicious"
    assert result.answers["1.1.1.1"]["verdict"] == "known_service"
    assert result.unchecked == {"not-an-ip": "invalid_ip"}


def test_key_in_header_only(api, fixture):
    api.post(URL, json=fixture("batch.json"))
    Client("secret-key").lookup(["222.140.182.96"])
    request = api.calls[0].request
    assert request.headers["X-API-Key"] == "secret-key"
    assert request.headers["User-Agent"].startswith("whatoblock-elastic/")
    assert "secret-key" not in request.url


def test_entries_refused_partway_are_unchecked(api, fixture):
    api.post(URL, json=fixture("batch-quota-partway.json"))
    result = Client("k").lookup(["222.140.182.96", "23.191.200.64", "136.158.30.165", "1.1.1.1"])
    assert set(result.answers) == {"222.140.182.96", "23.191.200.64"}
    assert result.unchecked == {"136.158.30.165": "quota_exhausted", "1.1.1.1": "quota_exhausted"}


def test_batches_follow_batch_size(api, fixture):
    api.post(URL, json=fixture("batch.json"))
    addresses = [f"198.51.100.{i}" for i in range(120)]
    Client("k", batch_size=50).lookup(addresses + addresses[:10])
    sizes = [len(json.loads(call.request.body)["ips"]) for call in api.calls]
    assert sizes == [50, 50, 20]


def test_rate_limited_is_retried_once_with_the_same_idempotency_key(api, fixture, no_sleep):
    api.post(URL, status=429, json=RATE_LIMITED, headers={"Retry-After": "2"})
    api.post(URL, json=fixture("batch.json"))
    result = Client("k").lookup(["222.140.182.96"])
    assert "222.140.182.96" in result.answers
    assert no_sleep == [2]
    keys = {call.request.headers["Idempotency-Key"] for call in api.calls}
    assert len(api.calls) == 2 and len(keys) == 1


def test_rate_limited_twice_leaves_the_batch_unchecked(api):
    api.post(URL, status=429, json=RATE_LIMITED, headers={"Retry-After": "1"})
    api.post(URL, status=429, json=RATE_LIMITED, headers={"Retry-After": "1"})
    result = Client("k").lookup(["222.140.182.96"])
    assert result.unchecked == {"222.140.182.96": "rate_limited"}


def test_quota_exhausted_is_not_waited_out_and_stops_the_run(api, no_sleep):
    api.post(URL, status=429, json=QUOTA, headers={"Retry-After": "48645"})
    addresses = [f"198.51.100.{i}" for i in range(80)]
    result = Client("k").lookup(addresses)
    assert len(api.calls) == 1
    assert no_sleep == []
    assert result.answers == {}
    assert set(result.unchecked) == set(addresses)
    assert set(result.unchecked.values()) == {"quota_exhausted"}


def test_unavailable_with_a_long_retry_after_is_not_retried(api, no_sleep):
    api.post(
        URL,
        status=503,
        json={"error": "unavailable", "code": "unavailable", "message": "Try again shortly."},
        headers={"Retry-After": "120"},
    )
    result = Client("k").lookup(["222.140.182.96"])
    assert no_sleep == []
    assert result.unchecked == {"222.140.182.96": "unavailable"}


def test_unauthorized(api):
    api.post(
        URL,
        status=401,
        json={
            "error": "unauthorized",
            "code": "unauthorized",
            "message": "Provided API key is not valid.",
        },
    )
    result = Client("k").lookup(["222.140.182.96"])
    assert result.unchecked == {"222.140.182.96": "unauthorized"}


def test_dropped_connection_is_retried_once(api, fixture):
    api.post(URL, body=requests.ConnectionError("connection reset"))
    api.post(URL, json=fixture("batch.json"))
    result = Client("k").lookup(["222.140.182.96"])
    assert "222.140.182.96" in result.answers


def test_html_error_page(api):
    api.post(URL, status=400, body="<html>Bad Request</html>", content_type="text/html")
    result = Client("k").lookup(["fe80::1%eth0"])
    assert result.unchecked == {"fe80::1%eth0": "http_error"}
