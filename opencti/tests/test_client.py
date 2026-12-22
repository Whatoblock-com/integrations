import pytest
import requests
from conftest import recorded
from urllib3.exceptions import MaxRetryError, ReadTimeoutError

from whatoblock.client import WhatoblockError


def test_returns_the_answer_and_sends_key_and_user_agent(make_client):
    client, session = make_client("malicious-222.140.182.96.json")
    answer = client.lookup("222.140.182.96")
    assert answer["verdict"] == "malicious"
    assert session.urls == ["https://api.whatoblock.com/v1/ip/222.140.182.96"]
    assert session.headers["X-API-Key"] == "test-key"
    assert session.headers["User-Agent"] == "whatoblock-opencti/test"


def test_ipv6_address_goes_into_the_path_as_written(make_client):
    client, session = make_client("suspicious-2605-a140-2087-4287--1.json")
    client.lookup("2605:a140:2087:4287::1")
    assert session.urls == ["https://api.whatoblock.com/v1/ip/2605:a140:2087:4287::1"]


def test_rate_limited_is_retried_once_after_retry_after(make_client, sleeps):
    client, _ = make_client("error-429-rate_limited.json", "not_seen-193.0.14.129.json")
    assert client.lookup("193.0.14.129")["verdict"] == "not_seen"
    assert sleeps == [1]


def test_rate_limited_twice_fails(make_client, sleeps):
    client, _ = make_client("error-429-rate_limited.json", "error-429-rate_limited.json")
    with pytest.raises(WhatoblockError) as err:
        client.lookup("193.0.14.129")
    assert err.value.code == "rate_limited"
    assert sleeps == [1]


def test_quota_exhausted_is_never_waited_out(make_client, sleeps):
    client, session = make_client("error-429-quota_exhausted.json")
    with pytest.raises(WhatoblockError) as err:
        client.lookup("193.0.14.129")
    assert err.value.status == 429
    assert err.value.code == "quota_exhausted"
    assert "resets at 2026-12-16T00:00:00Z" in str(err.value)
    assert sleeps == []
    assert len(session.urls) == 1


def test_unavailable_with_short_retry_after_is_retried(make_client, sleeps):
    client, _ = make_client("error-503-unavailable.json", "known_service-1.1.1.1.json")
    assert client.lookup("1.1.1.1")["verdict"] == "known_service"
    assert sleeps == [30]


def test_unavailable_with_long_retry_after_fails_at_once(make_client, sleeps):
    long_wait = {
        "status": 503,
        "headers": {"retry-after": "600"},
        "body": {
            "error": "unavailable",
            "code": "unavailable",
            "message": "Try again later.",
        },
    }
    client, _ = make_client(long_wait)
    with pytest.raises(WhatoblockError):
        client.lookup("1.1.1.1")
    assert sleeps == []


def test_unauthorized_fails(make_client):
    client, _ = make_client("error-401.json")
    with pytest.raises(WhatoblockError) as err:
        client.lookup("1.1.1.1")
    assert err.value.status == 401
    assert "test-key" not in str(err.value)


def test_dropped_connection_is_retried_once(make_client):
    client, _ = make_client(requests.ConnectionError("reset"), "known_service-1.1.1.1.json")
    assert client.lookup("1.1.1.1")["verdict"] == "known_service"


def test_two_dropped_connections_fail(make_client):
    client, _ = make_client(requests.ConnectionError("reset"), requests.ConnectionError("reset"))
    with pytest.raises(WhatoblockError, match="not reachable: ConnectionError"):
        client.lookup("1.1.1.1")


@pytest.mark.parametrize(
    "timeout",
    [
        requests.ReadTimeout("slow"),
        # How requests reports a read timeout when urllib3 retries are off.
        requests.ConnectionError(
            MaxRetryError(None, "/v1/ip/1.1.1.1", ReadTimeoutError(None, "/", "timed out"))
        ),
    ],
)
def test_timeout_names_the_wait(make_client, timeout):
    client, _ = make_client(timeout, timeout)
    with pytest.raises(WhatoblockError, match="did not answer within 30 seconds"):
        client.lookup("1.1.1.1")


def test_error_without_json_has_no_code(make_client):
    client, _ = make_client({"status": 500, "headers": {}, "body": "<html>"})
    with pytest.raises(WhatoblockError) as err:
        client.lookup("1.1.1.1")
    assert str(err.value) == "whatoblock API answered 500: no JSON body"
    assert err.value.code is None


def test_answer_without_a_verdict_is_a_failure(make_client):
    client, _ = make_client({"status": 200, "headers": {}, "body": "<html>"})
    with pytest.raises(WhatoblockError):
        client.lookup("1.1.1.1")


def malicious_with(**fields):
    record = recorded("malicious-222.140.182.96.json")
    record["body"].update(fields)
    return record


@pytest.mark.parametrize(
    ("fields", "named"),
    [
        ({"score": "high"}, "score"),
        ({"valid_until": "tomorrow"}, "valid_until"),
        ({"last_seen": "2026-12-07T03:00:00"}, "last_seen"),
        ({"reasons": "c2_server"}, "reasons"),
        ({"asn": {"number": "AS4837"}}, "asn"),
        ({"c2": ["sample"]}, "c2"),
        ({"country": 156}, "country"),
    ],
)
def test_answer_with_unexpected_values_is_a_failure(make_client, fields, named):
    client, _ = make_client(malicious_with(**fields))
    with pytest.raises(WhatoblockError) as err:
        client.lookup("222.140.182.96")
    assert str(err.value) == f"whatoblock API answered 200 with unexpected values in: {named}"


def test_null_lists_read_as_empty(make_client):
    client, _ = make_client(malicious_with(reasons=None, earlier_reasons=None, c2=None))
    answer = client.lookup("222.140.182.96")
    assert answer["reasons"] == []
    assert answer["earlier_reasons"] == []
