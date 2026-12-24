import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests
from conftest import FakeSession, recorded
from urllib3.exceptions import MaxRetryError, NewConnectionError, ProtocolError, ReadTimeoutError
from urllib3.util import parse_url

from whatoblock.client import (
    HOLD_QUOTA_MAX,
    HOLD_UNAUTHORIZED,
    WhatoblockClient,
    WhatoblockError,
)


def test_returns_the_answer_and_sends_key_and_user_agent(make_client):
    client, session = make_client("malicious-203.0.113.96.json")
    answer = client.lookup("203.0.113.96")
    assert answer["verdict"] == "malicious"
    assert session.urls == ["https://api.whatoblock.com/v1/ip/203.0.113.96"]
    assert session.headers["X-API-Key"] == "test-key"
    assert session.headers["User-Agent"] == "whatoblock-opencti/test"


def test_ipv6_address_goes_into_the_path_as_written(make_client):
    client, session = make_client("suspicious-2001-db8-2087-4287--1.json")
    client.lookup("2001:db8:2087:4287::1")
    assert session.urls == ["https://api.whatoblock.com/v1/ip/2001:db8:2087:4287::1"]


def test_rate_limited_is_retried_once_after_retry_after(make_client, sleeps):
    client, _ = make_client("error-429-rate_limited.json", "not_seen-192.0.2.129.json")
    assert client.lookup("192.0.2.129")["verdict"] == "not_seen"
    assert sleeps == [1]


def test_rate_limited_twice_fails(make_client, sleeps):
    client, _ = make_client("error-429-rate_limited.json", "error-429-rate_limited.json")
    with pytest.raises(WhatoblockError) as err:
        client.lookup("192.0.2.129")
    assert err.value.code == "rate_limited"
    assert sleeps == [1]


def test_quota_exhausted_is_never_waited_out(make_client, sleeps):
    client, session = make_client("error-429-quota_exhausted.json")
    with pytest.raises(WhatoblockError) as err:
        client.lookup("192.0.2.129")
    assert err.value.status == 429
    assert err.value.code == "quota_exhausted"
    assert "resets at 2026-12-16T00:00:00Z" in str(err.value)
    assert sleeps == []
    assert len(session.urls) == 1


def test_unavailable_with_short_retry_after_is_retried(make_client, sleeps):
    client, _ = make_client("error-503-unavailable.json", "known_service-192.0.2.53.json")
    assert client.lookup("192.0.2.53")["verdict"] == "known_service"
    assert sleeps == [30]


def idempotency_keys(session):
    return [kwargs["headers"]["Idempotency-Key"] for kwargs in session.kwargs]


def test_retry_after_unavailable_sends_the_same_idempotency_key(make_client, sleeps):
    client, session = make_client("error-503-unavailable.json", "known_service-192.0.2.53.json")
    client.lookup("192.0.2.53")
    keys = idempotency_keys(session)
    assert len(keys) == 2
    assert keys[0] == keys[1]
    assert re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", keys[0])


def test_retry_after_rate_limited_sends_the_same_idempotency_key(make_client, sleeps):
    client, session = make_client("error-429-rate_limited.json", "not_seen-192.0.2.129.json")
    client.lookup("192.0.2.129")
    keys = idempotency_keys(session)
    assert len(keys) == 2 and keys[0] == keys[1]


def test_resend_after_a_connection_not_opened_sends_the_same_idempotency_key(make_client):
    refused = requests.ConnectionError(NewConnectionError(None, "Connection refused"))
    client, session = make_client(refused, "not_seen-192.0.2.129.json")
    client.lookup("192.0.2.129")
    keys = idempotency_keys(session)
    assert len(keys) == 2 and keys[0] == keys[1]


def test_each_lookup_has_its_own_idempotency_key(make_client):
    client, session = make_client("not_seen-192.0.2.129.json", "not_seen-192.0.2.129.json")
    client.lookup("192.0.2.129")
    client.lookup("192.0.2.129")
    keys = idempotency_keys(session)
    assert len(keys) == 2 and keys[0] != keys[1]


def test_idempotency_key_is_not_a_session_header(make_client):
    client, session = make_client("not_seen-192.0.2.129.json")
    client.lookup("192.0.2.129")
    assert "Idempotency-Key" not in session.headers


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
        client.lookup("192.0.2.53")
    assert sleeps == []


def test_unauthorized_fails(make_client):
    client, _ = make_client("error-401.json")
    with pytest.raises(WhatoblockError) as err:
        client.lookup("192.0.2.53")
    assert err.value.status == 401
    assert "test-key" not in str(err.value)


def refused_connection():
    """How requests reports a connection that could not be opened."""
    return requests.ConnectionError(
        MaxRetryError(None, "/v1/ip/192.0.2.53", NewConnectionError(None, "Connection refused"))
    )


def test_connection_that_could_not_be_opened_is_retried_once(make_client):
    client, session = make_client(refused_connection(), "known_service-192.0.2.53.json")
    assert client.lookup("192.0.2.53")["verdict"] == "known_service"
    assert len(session.urls) == 2


def test_two_connections_that_could_not_be_opened_fail(make_client):
    client, _ = make_client(refused_connection(), refused_connection())
    with pytest.raises(WhatoblockError, match="not reachable: ConnectionError"):
        client.lookup("192.0.2.53")


@pytest.mark.parametrize(
    "dropped",
    [
        requests.ConnectionError("reset"),
        requests.ConnectionError(
            ProtocolError("Connection aborted.", ConnectionResetError(104, "reset"))
        ),
        # A read timeout while the body arrives: no MaxRetryError around it
        requests.ConnectionError(ReadTimeoutError(None, "/", "Read timed out.")),
    ],
)
def test_connection_dropped_after_the_request_is_not_retried(make_client, dropped):
    client, session = make_client(dropped, "known_service-192.0.2.53.json")
    with pytest.raises(WhatoblockError):
        client.lookup("192.0.2.53")
    assert len(session.urls) == 1


@pytest.mark.parametrize(
    "timeout",
    [
        requests.ReadTimeout("slow"),
        # How requests reports a read timeout when urllib3 retries are off.
        requests.ConnectionError(
            MaxRetryError(None, "/v1/ip/192.0.2.53", ReadTimeoutError(None, "/", "timed out"))
        ),
    ],
)
def test_timeout_names_the_wait_and_is_not_retried(make_client, timeout):
    client, session = make_client(timeout, timeout)
    with pytest.raises(WhatoblockError, match="did not answer within 30 seconds"):
        client.lookup("192.0.2.53")
    assert len(session.urls) == 1


def test_error_without_json_has_no_code(make_client):
    client, _ = make_client({"status": 500, "headers": {}, "body": "<html>"})
    with pytest.raises(WhatoblockError) as err:
        client.lookup("192.0.2.53")
    assert str(err.value) == "whatoblock API answered 500: no JSON body"
    assert err.value.code is None


@pytest.mark.parametrize("status", [200, 429, 503])
def test_deeply_nested_json_is_a_client_error(make_client, sleeps, status):
    nested = "[" * 100000 + "]" * 100000
    client, session = make_client({"status": status, "headers": {}, "body": nested})
    with pytest.raises(WhatoblockError) as err:
        client.lookup("192.0.2.53")
    expected = "200 without JSON" if status == 200 else f"{status}: no JSON body"
    assert expected in str(err.value)
    assert len(session.urls) == 1


def test_answer_without_a_verdict_is_a_failure(make_client):
    client, _ = make_client({"status": 200, "headers": {}, "body": "<html>"})
    with pytest.raises(WhatoblockError):
        client.lookup("192.0.2.53")


def malicious_with(**fields):
    record = recorded("malicious-203.0.113.96.json")
    record["body"].update(fields)
    return record


@pytest.mark.parametrize(
    ("fields", "named"),
    [
        ({"score": "high"}, "score"),
        ({"valid_until": "tomorrow"}, "valid_until"),
        ({"last_seen": "2026-12-07T03:00:00"}, "last_seen"),
        ({"reasons": "c2_server"}, "reasons"),
        ({"asn": {"number": "AS64496"}}, "asn"),
        ({"c2": ["sample"]}, "c2"),
        ({"country": 156}, "country"),
    ],
)
def test_answer_with_unexpected_values_is_a_failure(make_client, fields, named):
    client, _ = make_client(malicious_with(**fields))
    with pytest.raises(WhatoblockError) as err:
        client.lookup("203.0.113.96")
    assert str(err.value) == f"whatoblock API answered 200 with unexpected values in: {named}"


def malicious_with_sample(**fields):
    record = recorded("malicious-203.0.113.96.json")
    record["body"]["c2"]["samples"][0].update(fields)
    return record


@pytest.mark.parametrize(
    "fields",
    [
        {"sha256": ["x"]},
        {"sha256": "not-a-hash"},
        {"sha256": "a" * 63},
        {"sha1": "z" * 40},
        {"md5": 5},
    ],
)
def test_sample_hash_that_is_not_a_digest_is_a_failure(make_client, fields):
    client, _ = make_client(malicious_with_sample(**fields))
    with pytest.raises(WhatoblockError, match="unexpected values in: c2$"):
        client.lookup("203.0.113.96")


def test_sample_without_sha1_and_md5_is_read(make_client):
    client, _ = make_client(malicious_with_sample(sha1=None, md5=None))
    assert client.lookup("203.0.113.96")["verdict"] == "malicious"


@pytest.mark.parametrize(
    ("last_seen", "valid_until"),
    [
        ("2099-01-01T00:00:00Z", "2098-01-01T00:00:00Z"),
        ("2027-01-01T00:00:00Z", "2027-01-01T00:00:00Z"),
    ],
)
def test_valid_until_not_after_last_seen_is_a_failure(make_client, last_seen, valid_until):
    client, _ = make_client(malicious_with(last_seen=last_seen, valid_until=valid_until))
    with pytest.raises(WhatoblockError, match="unexpected values in: valid_until$"):
        client.lookup("203.0.113.96")


def test_window_that_is_not_an_object_is_a_failure(make_client):
    client, _ = make_client(malicious_with(window=[168]))
    with pytest.raises(WhatoblockError, match="unexpected values in: window$"):
        client.lookup("203.0.113.96")


def test_null_lists_read_as_empty(make_client):
    client, _ = make_client(malicious_with(reasons=None, earlier_reasons=None, c2=None))
    answer = client.lookup("203.0.113.96")
    assert answer["reasons"] == []
    assert answer["earlier_reasons"] == []


def test_redirect_is_not_followed(make_client):
    redirect = {
        "status": 301,
        "headers": {"location": "https://elsewhere.example/v1/ip/192.0.2.1"},
        "body": "",
    }
    client, session = make_client(redirect)
    with pytest.raises(WhatoblockError) as err:
        client.lookup("192.0.2.1")
    assert str(err.value) == (
        "whatoblock API answered 301, a redirect, not followed: check WHATOBLOCK_API_BASE_URL"
    )
    assert err.value.status == 301
    assert [{k: v for k, v in kw.items() if k != "headers"} for kw in session.kwargs] == [
        {"allow_redirects": False, "stream": True}
    ]


def test_body_over_the_limit_is_not_read(make_client):
    body = {"ip": "192.0.2.1", "verdict": "not_seen", "padding": "x" * (1024 * 1024)}
    client, _ = make_client({"status": 200, "headers": {}, "body": body})
    with pytest.raises(WhatoblockError, match="with a body over 1048576 bytes"):
        client.lookup("192.0.2.1")


class _Recorder(BaseHTTPRequestHandler):
    """Records the requests it gets, answers with the class's `answer`."""

    seen = []
    answer = (200, {}, b"")

    def do_GET(self):  # noqa: N802
        self.seen.append({"path": self.path, **dict(self.headers)})
        status, headers, body = self.answer
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def log_message(self, *args):
        pass


def _serve(handler, host="127.0.0.1"):
    server = ThreadingHTTPServer((host, 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _client(server):
    return WhatoblockClient(
        api_key="test-key",
        user_agent="whatoblock-opencti/test",
        base_url=f"http://127.0.0.1:{server.server_port}",
        timeout=5,
    )


def test_redirect_to_another_host_never_gets_the_key_over_a_real_connection():
    class Elsewhere(_Recorder):
        seen = []
        answer = (200, {}, json.dumps({"ip": "192.0.2.1", "verdict": "not_seen"}).encode())

    elsewhere = _serve(Elsewhere, host="127.0.0.2")

    class Api(_Recorder):
        seen = []
        answer = (
            301,
            {"Location": f"http://127.0.0.2:{elsewhere.server_port}/v1/ip/192.0.2.1"},
            b"",
        )

    api = _serve(Api)
    try:
        with pytest.raises(WhatoblockError, match="answered 301, a redirect"):
            _client(api).lookup("192.0.2.1")
    finally:
        for server in (api, elsewhere):
            server.shutdown()
            server.server_close()
    assert len(Api.seen) == 1
    assert Elsewhere.seen == []


def test_body_over_the_limit_is_not_read_over_a_real_connection():
    class Big(_Recorder):
        seen = []
        answer = (200, {"Content-Type": "application/json"}, b" " * (3 * 1024 * 1024))

    server = _serve(Big)
    try:
        with pytest.raises(WhatoblockError, match="answered 200 with a body over"):
            _client(server).lookup("192.0.2.1")
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize(
    "url", ["http://api.whatoblock.com", "ftp://api.whatoblock.com", "api.whatoblock.com"]
)
def test_base_url_without_https_is_refused(url):
    with pytest.raises(ValueError, match="must use https"):
        WhatoblockClient(api_key="k", user_agent="t", base_url=url)


@pytest.mark.parametrize(
    "url",
    [
        # urllib3 reads the host of these as evil.example, urlsplit as 127.0.0.1.
        "http://evil.example\\@127.0.0.1/",
        "http://evil.example:8000\\@127.0.0.1:9/",
        "https://api.whatoblock.com\\@evil.example/",
        "http://user@127.0.0.1:8000",
        "http://evil.example@127.0.0.1:8000",
        "https://user:secret@api.whatoblock.com",
        "http://127.0.0.1:80\\@evil.example/",
        "http://evil.example%2F@127.0.0.1/",
    ],
)
def test_base_url_with_user_info_or_a_backslash_is_refused(url):
    with pytest.raises(ValueError, match="without user info or a backslash"):
        WhatoblockClient(api_key="k", user_agent="t", base_url=url)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1#@evil.example/",
        "http://127.0.0.1/?@evil.example/",
        "http://LOCALHOST:8000",
        "http://[::1]:8000/",
        "http://evil.example/#@127.0.0.1",
        "http://0x7f000001/",
        "http://127.0.0.1.evil.example/",
    ],
)
def test_plain_http_is_accepted_only_when_requests_connects_to_loopback(url):
    try:
        WhatoblockClient(api_key="k", user_agent="t", base_url=url)
    except ValueError:
        return
    # The host requests connects to, as urllib3 reads the prepared URL.
    host = parse_url(requests.Request("GET", url).prepare().url).host
    assert host.lower() in {"127.0.0.1", "localhost", "[::1]"}


@pytest.mark.parametrize(
    "url", ["http://localhost:8000", "http://127.0.0.1:8000", "http://[::1]:8000"]
)
def test_plain_http_is_accepted_on_a_loopback_address(url):
    WhatoblockClient(api_key="k", user_agent="t", base_url=url)


class Clock:
    """A monotonic clock the test moves by hand."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def held_client(clock, *answers, api_key="test-key"):
    session = FakeSession(*answers)
    client = WhatoblockClient(
        api_key=api_key,
        user_agent="whatoblock-opencti/test",
        session=session,
        sleep=lambda _: None,
        clock=clock,
    )
    return client, session


def test_refused_key_sends_nothing_for_five_minutes():
    clock = Clock()
    client, session = held_client(clock, "error-401.json", "not_seen-192.0.2.129.json")
    with pytest.raises(WhatoblockError) as first:
        client.lookup("192.0.2.129")
    clock.now += HOLD_UNAUTHORIZED - 1
    with pytest.raises(WhatoblockError) as held:
        client.lookup("192.0.2.129")
    assert str(held.value) == (
        f"{first.value} (answer to an earlier lookup with this key, no request sent)"
    )
    assert held.value.status == 401
    assert len(session.urls) == 1
    clock.now += 2
    assert client.lookup("192.0.2.129")["verdict"] == "not_seen"
    assert len(session.urls) == 2


def test_hold_is_shared_by_clients_of_the_same_key_only():
    clock = Clock()
    client, _ = held_client(clock, "error-401.json")
    with pytest.raises(WhatoblockError):
        client.lookup("192.0.2.129")
    same_key, same_session = held_client(clock, "not_seen-192.0.2.129.json")
    with pytest.raises(WhatoblockError, match="no request sent"):
        same_key.lookup("192.0.2.129")
    assert same_session.urls == []
    other_key, other_session = held_client(clock, "not_seen-192.0.2.129.json", api_key="new-key")
    assert other_key.lookup("192.0.2.129")["verdict"] == "not_seen"
    assert len(other_session.urls) == 1


def test_quota_exhausted_is_held_until_the_reset_at_most_15_minutes():
    clock = Clock()
    client, session = held_client(
        clock, "error-429-quota_exhausted.json", "not_seen-192.0.2.129.json"
    )
    with pytest.raises(WhatoblockError):
        client.lookup("192.0.2.129")
    clock.now += HOLD_QUOTA_MAX - 1
    with pytest.raises(WhatoblockError, match="quota_exhausted.*no request sent") as held:
        client.lookup("192.0.2.129")
    assert held.value.code == "quota_exhausted"
    clock.now += 2
    assert client.lookup("192.0.2.129")["verdict"] == "not_seen"
    assert len(session.urls) == 2


def test_quota_exhausted_with_a_near_reset_is_held_until_then():
    clock = Clock()
    near = {
        "status": 429,
        "headers": {"retry-after": "120"},
        "body": {"code": "quota_exhausted", "message": "Used up."},
    }
    client, _ = held_client(clock, near, "not_seen-192.0.2.129.json")
    with pytest.raises(WhatoblockError):
        client.lookup("192.0.2.129")
    clock.now += 121
    assert client.lookup("192.0.2.129")["verdict"] == "not_seen"


@pytest.mark.parametrize("wait,hold", [(120, 120), (3540, HOLD_QUOTA_MAX)])
def test_hourly_limit_holds_the_key(wait, hold):
    clock = Clock()
    limited = {
        "status": 429,
        "headers": {"retry-after": str(wait)},
        "body": {"code": "rate_limited", "message": "Too many requests."},
    }
    client, session = held_client(clock, limited, "not_seen-192.0.2.129.json")
    with pytest.raises(WhatoblockError):
        client.lookup("192.0.2.129")
    clock.now += hold - 1
    with pytest.raises(WhatoblockError, match="rate_limited.*no request sent"):
        client.lookup("192.0.2.129")
    assert len(session.urls) == 1
    clock.now += 2
    assert client.lookup("192.0.2.129")["verdict"] == "not_seen"


@pytest.mark.parametrize(
    "answers",
    [
        ("error-429-rate_limited.json", "error-429-rate_limited.json"),
        ("error-503-unavailable.json", "error-503-unavailable.json"),
        ({"status": 500, "headers": {}, "body": "<html>"},),
    ],
)
def test_other_errors_do_not_hold_the_key(answers):
    client, _ = held_client(Clock(), *answers, "not_seen-192.0.2.129.json")
    with pytest.raises(WhatoblockError):
        client.lookup("192.0.2.129")
    assert client.lookup("192.0.2.129")["verdict"] == "not_seen"


def test_hold_is_thread_safe():
    clock = Clock()
    client, _ = held_client(clock, "error-401.json")
    with pytest.raises(WhatoblockError):
        client.lookup("192.0.2.129")
    errors = []

    def lookup():
        try:
            held_client(clock)[0].lookup("192.0.2.129")
        except WhatoblockError as err:
            errors.append(str(err))

    threads = [threading.Thread(target=lookup) for _ in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(errors) == 20
    assert all("no request sent" in e for e in errors)


def test_read_timeout_is_not_retried(make_client):
    client, session = make_client(
        requests.ReadTimeout("read timed out"), "known_service-192.0.2.53.json"
    )
    with pytest.raises(WhatoblockError, match="did not answer within 30 seconds"):
        client.lookup("192.0.2.53")
    assert len(session.urls) == 1


def test_connect_timeout_is_retried_once(make_client):
    client, session = make_client(
        requests.ConnectTimeout("connect timed out"), "known_service-192.0.2.53.json"
    )
    assert client.lookup("192.0.2.53")["verdict"] == "known_service"
    assert len(session.urls) == 2


def test_broken_answer_is_not_retried(make_client):
    client, session = make_client(
        requests.exceptions.ChunkedEncodingError("cut"), "known_service-192.0.2.53.json"
    )
    with pytest.raises(WhatoblockError, match="not reachable: ChunkedEncodingError"):
        client.lookup("192.0.2.53")
    assert len(session.urls) == 1


@pytest.mark.parametrize(
    "answer",
    [
        {"status": 503, "headers": {}, "body": "<html>Service unavailable</html>"},
        {"status": 503, "headers": {}, "body": {"code": "unavailable", "message": ""}},
        {"status": 502, "headers": {}, "body": ""},
        {"status": 504, "headers": {}, "body": ""},
    ],
)
def test_server_error_without_retry_after_is_not_retried(make_client, sleeps, answer):
    client, session = make_client(answer, "known_service-192.0.2.53.json")
    with pytest.raises(WhatoblockError, match=f"answered {answer['status']}"):
        client.lookup("192.0.2.53")
    assert sleeps == []
    assert len(session.urls) == 1


def test_rate_limited_without_retry_after_waits_one_second(make_client, sleeps):
    no_header = {
        "status": 429,
        "headers": {},
        "body": {"code": "rate_limited", "message": "Too many requests."},
    }
    client, _ = make_client(no_header, "known_service-192.0.2.53.json")
    assert client.lookup("192.0.2.53")["verdict"] == "known_service"
    assert sleeps == [1]


class _StallingBodyHandler(BaseHTTPRequestHandler):
    """A local API that sends the headers at once, then stalls in the body."""

    requests_seen = []

    def do_GET(self):  # noqa: N802
        self.requests_seen.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "100")
        self.end_headers()
        self.wfile.write(b'{"ip": "192.0.2.53",')
        self.wfile.flush()
        time.sleep(2)

    def log_message(self, *args):
        pass


def test_body_that_stalls_after_the_headers_is_not_retried():
    """The lookup reached the API and may be counted: not sent again."""
    server = _serve(_StallingBodyHandler)
    try:
        client = WhatoblockClient(
            api_key="test-key",
            user_agent="whatoblock-opencti/test",
            base_url=f"http://127.0.0.1:{server.server_port}",
            timeout=1,
        )
        with pytest.raises(WhatoblockError) as err:
            client.lookup("192.0.2.53")
    finally:
        server.shutdown()
        server.server_close()
    assert str(err.value) == "whatoblock API did not answer within 1 seconds"
    assert len(_StallingBodyHandler.requests_seen) == 1


def test_refused_connection_is_retried_once_over_a_real_socket():
    """Nothing listens on the port: the connection cannot be opened, tried twice."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _StallingBodyHandler)
    port = server.server_port
    server.server_close()
    session = requests.Session()
    calls = []
    get = session.get
    session.get = lambda *a, **k: calls.append(a) or get(*a, **k)
    client = WhatoblockClient(
        api_key="test-key",
        user_agent="whatoblock-opencti/test",
        base_url=f"http://127.0.0.1:{port}",
        timeout=1,
        session=session,
    )
    with pytest.raises(WhatoblockError, match="not reachable: ConnectionError"):
        client.lookup("192.0.2.53")
    assert len(calls) == 2
