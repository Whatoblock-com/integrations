import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests
import responses

from whatoblock_elastic.api import BACKOFF, Client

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
UNAVAILABLE = {"error": "unavailable", "code": "unavailable", "message": "Try again shortly."}
MALICIOUS = "198.51.100.10"


@pytest.fixture
def api():
    with responses.RequestsMock(assert_all_requests_are_fired=False) as mock:
        yield mock


def answer(fixture, ip=MALICIOUS):
    return next(entry for entry in fixture("batch.json")["results"] if entry["ip"] == ip)


def batch_of(*entries):
    return {"results": list(entries), "errors": [], "duplicates": [], "counted": len(entries)}


def keys(api):
    return [call.request.headers["Idempotency-Key"] for call in api.calls]


def test_batch_splits_answers_and_unchecked(api, fixture):
    recorded = fixture("batch.json")
    api.post(URL, json=recorded)
    sent = [entry["ip"] for entry in recorded["results"]] + ["not-an-ip"]
    result = Client("k").lookup(sent)
    assert len(result.answers) == 8
    assert result.answers[MALICIOUS]["verdict"] == "malicious"
    assert result.answers["198.51.100.53"]["verdict"] == "known_service"
    assert result.unchecked == {"not-an-ip": "invalid_ip"}


def test_key_in_header_only(api, fixture):
    api.post(URL, json=fixture("batch.json"))
    Client("secret-key").lookup([MALICIOUS])
    request = api.calls[0].request
    assert request.headers["X-API-Key"] == "secret-key"
    assert request.headers["User-Agent"].startswith("whatoblock-elastic/")
    assert "secret-key" not in request.url
    assert json.loads(request.body) == {"ips": [MALICIOUS]}


def test_entries_refused_partway_are_unchecked(api, fixture):
    api.post(URL, json=fixture("batch-quota-partway.json"))
    result = Client("k").lookup([MALICIOUS, "203.0.113.20", "203.0.113.21", "198.51.100.53"])
    assert set(result.answers) == {MALICIOUS, "203.0.113.20"}
    assert result.unchecked == {
        "203.0.113.21": "quota_exhausted",
        "198.51.100.53": "quota_exhausted",
    }


def test_refused_partway_stops_before_the_next_batch(api, fixture):
    api.post(URL, json=fixture("batch-quota-partway.json"))
    sent = [MALICIOUS, "203.0.113.20", "203.0.113.21", "198.51.100.53"]
    result = Client("k", batch_size=4).lookup(sent + ["198.51.100.99"])
    assert len(api.calls) == 1
    assert result.unchecked["198.51.100.99"] == "quota_exhausted"


def test_batches_follow_batch_size(api):
    api.post(URL, json=batch_of())
    addresses = [f"198.51.100.{i}" for i in range(120)]
    Client("k", batch_size=50).lookup(addresses + addresses[:10])
    sizes = [len(json.loads(call.request.body)["ips"]) for call in api.calls]
    assert sizes == [50, 50, 20]
    assert len(set(keys(api))) == 3


@pytest.mark.parametrize("size", [0, -1, 1001, True, 2.5, "50"])
def test_batch_size_must_fit_the_api(size):
    with pytest.raises(ValueError):
        Client("k", batch_size=size)


def test_rate_limited_is_retried_once_with_the_same_idempotency_key(api, fixture, no_sleep):
    api.post(URL, status=429, json=RATE_LIMITED, headers={"Retry-After": "2"})
    api.post(URL, json=fixture("batch.json"))
    result = Client("k").lookup([MALICIOUS])
    assert MALICIOUS in result.answers
    assert no_sleep == [2]
    assert len(api.calls) == 2 and len(set(keys(api))) == 1


def test_rate_limited_twice_leaves_the_batch_unchecked(api):
    api.post(URL, status=429, json=RATE_LIMITED, headers={"Retry-After": "1"})
    api.post(URL, status=429, json=RATE_LIMITED, headers={"Retry-After": "1"})
    result = Client("k").lookup([MALICIOUS])
    assert result.unchecked == {MALICIOUS: "rate_limited"}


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
    api.post(URL, status=503, json=UNAVAILABLE, headers={"Retry-After": "120"})
    result = Client("k").lookup([MALICIOUS])
    assert no_sleep == []
    assert result.unchecked == {MALICIOUS: "unavailable"}


@pytest.mark.parametrize("value", ["-1", "0", "soon", "1.5"])
def test_odd_retry_after_is_waited_safely(api, fixture, no_sleep, value):
    api.post(URL, status=503, json=UNAVAILABLE, headers={"Retry-After": value})
    api.post(URL, json=fixture("batch.json"))
    result = Client("k").lookup([MALICIOUS])
    assert MALICIOUS in result.answers
    assert len(no_sleep) == 1 and 1 <= no_sleep[0] <= BACKOFF
    assert len(set(keys(api))) == 1


def test_server_error_without_retry_after_backs_off_once(api, fixture, no_sleep):
    api.post(URL, status=504, body="<html>Gateway Timeout</html>", content_type="text/html")
    api.post(URL, json=fixture("batch.json"))
    result = Client("k").lookup([MALICIOUS])
    assert MALICIOUS in result.answers
    assert no_sleep == [BACKOFF]
    assert len(set(keys(api))) == 1


def test_unauthorized_stops_the_run(api):
    api.post(
        URL,
        status=401,
        json={
            "error": "unauthorized",
            "code": "unauthorized",
            "message": "Provided API key is not valid.",
        },
    )
    addresses = [f"198.51.100.{i}" for i in range(80)]
    result = Client("k").lookup(addresses)
    assert len(api.calls) == 1
    assert set(result.unchecked.values()) == {"unauthorized"} and len(result.unchecked) == 80


def test_dropped_connection_is_retried_once_with_the_same_key(api, fixture):
    api.post(URL, body=requests.ConnectionError("connection reset"))
    api.post(URL, json=fixture("batch.json"))
    result = Client("k").lookup([MALICIOUS])
    assert MALICIOUS in result.answers
    assert len(set(keys(api))) == 1


def test_html_error_page(api):
    api.post(URL, status=400, body="<html>Bad Request</html>", content_type="text/html")
    result = Client("k").lookup(["198.51.100.7"])
    assert result.unchecked == {"198.51.100.7": "http_error"}


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirects_are_not_followed(api, status):
    api.post(URL, status=status, headers={"Location": "https://other.example.net/v1/ip"})
    api.post("https://other.example.net/v1/ip", json=batch_of())
    api.get("https://other.example.net/v1/ip", json=batch_of())
    result = Client("k").lookup(["198.51.100.7"])
    assert [call.request.url for call in api.calls] == [URL]
    assert result.unchecked == {"198.51.100.7": "redirect"}


@pytest.mark.parametrize(
    "status, body",
    [
        (200, b"<html>ok</html>"),
        (200, b"[" * 100000 + b"]" * 100000),
        (200, b"\xff\xfe\x00"),
        (200, json.dumps([]).encode()),
        (200, json.dumps({"errors": []}).encode()),
        (200, json.dumps({"results": {}}).encode()),
        (200, json.dumps({"results": [], "errors": {}}).encode()),
    ],
)
def test_odd_answers_leave_the_batch_unchecked(api, status, body):
    api.post(URL, status=status, body=body)
    api.post(URL, status=status, body=body)
    result = Client("k").lookup(["198.51.100.7"])
    assert result.answers == {}
    assert result.unchecked == {"198.51.100.7": "bad_response"}
    assert len(set(keys(api))) == 1


@pytest.mark.parametrize(
    "status, body, code",
    [
        (500, json.dumps([]).encode(), "unavailable"),
        (429, b"[" * 100000 + b"]" * 100000, "rate_limited"),
        (403, json.dumps({"code": ["x"], "message": {"a": 1}}).encode(), "forbidden"),
        (409, b"", "http_error"),
    ],
)
def test_odd_error_bodies_are_read_by_status(api, status, body, code):
    api.post(URL, status=status, body=body)
    api.post(URL, status=status, body=body)
    result = Client("k").lookup(["198.51.100.7"])
    assert result.unchecked == {"198.51.100.7": code}


def test_odd_results_are_not_answers(api, fixture):
    good = answer(fixture)
    api.post(
        URL,
        json={
            "results": [
                "198.51.100.1",
                dict(good, ip="198.51.100.2", input=["198.51.100.2"]),
                dict(good, ip="198.51.100.3", reasons=[{"x": 1}]),
                dict(good, ip="198.51.100.4", valid_until=4102444800),
                dict(good, ip="198.51.100.5", valid_until="soon"),
                dict(good, ip="198.51.100.6", score="88"),
                dict(good, ip="198.51.100.7", verdict="bad"),
                {"ip": "198.51.100.8", "error": ["quota_exhausted"]},
                dict(good, ip="203.0.113.99"),
                good,
            ],
            "errors": [{"index": "1", "error": "invalid_ip"}, {"index": 99}, "x"],
            "duplicates": [{"index": 0, "ip": ["x"]}],
        },
    )
    sent = [f"198.51.100.{i}" for i in range(1, 9)] + [MALICIOUS]
    result = Client("k").lookup(sent)
    assert set(result.answers) == {MALICIOUS}
    assert result.unchecked == {
        "198.51.100.1": "not_answered",
        "198.51.100.2": "not_answered",
        "198.51.100.3": "bad_response",
        "198.51.100.4": "bad_response",
        "198.51.100.5": "bad_response",
        "198.51.100.6": "bad_response",
        "198.51.100.7": "bad_response",
        "198.51.100.8": "bad_response",
    }


def test_results_map_by_input_and_index(api, fixture):
    good = answer(fixture)
    api.post(
        URL,
        json={
            "results": [dict(good, input="::ffff:198.51.100.10")],
            "errors": [{"index": 1, "input": "x" * 64, "error": "invalid_ip"}],
            "duplicates": [{"index": 2, "input": "::ffff:c633:640a", "ip": MALICIOUS}],
        },
    )
    sent = ["::ffff:198.51.100.10", "y" * 70, "::ffff:c633:640a"]
    result = Client("k").lookup(sent)
    assert set(result.answers) == {"::ffff:198.51.100.10", "::ffff:c633:640a"}
    assert result.unchecked == {"y" * 70: "invalid_ip"}


def test_values_that_are_not_text_are_never_sent(api):
    api.post(URL, json=batch_of())
    result = Client("k").lookup([["198.51.100.7"], 7, None, "198.51.100.7"])
    assert json.loads(api.calls[0].request.body) == {"ips": ["198.51.100.7"]}
    assert result.unchecked == {
        "['198.51.100.7']": "invalid_ip",
        "7": "invalid_ip",
        "None": "invalid_ip",
        "198.51.100.7": "not_answered",
    }


def test_a_failed_batch_keeps_the_batches_answered_before(api, fixture):
    first = [f"198.51.100.{i}" for i in range(10, 12)]
    api.post(URL, json=batch_of(answer(fixture), answer(fixture, "198.51.100.11")))
    api.post(URL, status=403, json={"code": "forbidden", "message": "Not allowed."})
    parts = list(Client("k", batch_size=2).batches(first + ["203.0.113.20", "203.0.113.21"]))
    assert set(parts[0].answers) == set(first)
    assert parts[1].unchecked == {"203.0.113.20": "forbidden", "203.0.113.21": "forbidden"}


def test_too_large_batch_is_sent_again_in_smaller_batches(api):
    api.post(
        URL,
        status=413,
        json={"code": "batch_too_large", "message": "Send at most 20 addresses per request."},
    )
    api.post(URL, json=batch_of())
    addresses = [f"198.51.100.{i}" for i in range(50)]
    Client("k").lookup(addresses)
    sizes = [len(json.loads(call.request.body)["ips"]) for call in api.calls]
    assert sizes == [50, 20, 20, 10]


def test_unexpected_client_error_never_raises(monkeypatch):
    client = Client("k")

    def broken(ips):
        raise RuntimeError("bug")

    monkeypatch.setattr(client, "_post", broken)
    result = client.lookup(["198.51.100.7"])
    assert result.unchecked == {"198.51.100.7": "client_error"}


class Server:
    """A local HTTP server that answers each request with the next scripted reply."""

    def __init__(self):
        self.replies, self.seen = [], []
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                server.seen.append((dict(self.headers), self.rfile.read(length)))
                status, body, cut = server.replies.pop(0)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body) + cut))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                if cut:
                    self.connection.shutdown(socket.SHUT_RDWR)
                self.close_connection = True

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


@pytest.fixture
def server():
    s = Server()
    yield s
    s.httpd.shutdown()


def test_cut_answer_is_replayed_with_the_same_key(server, fixture):
    body = json.dumps(batch_of(answer(fixture))).encode()
    server.replies = [(200, body[:40], 500), (200, body, 0)]
    result = Client("k", url=server.url).lookup([MALICIOUS])
    assert MALICIOUS in result.answers
    sent_keys = [headers["Idempotency-Key"] for headers, _ in server.seen]
    assert len(sent_keys) == 2 and len(set(sent_keys)) == 1


def test_answer_cut_twice_leaves_the_batch_unchecked(server, fixture):
    body = json.dumps(batch_of(answer(fixture))).encode()
    server.replies = [(200, body[:40], 500), (200, body[:40], 500)]
    result = Client("k", url=server.url).lookup([MALICIOUS])
    assert result.unchecked == {MALICIOUS: "incomplete_answer"}
