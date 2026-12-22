import json
import shutil
import sqlite3
import subprocess
import sys
from socket import AF_UNIX, SOCK_DGRAM, socket

import pytest
import requests
from conftest import FIELDS_READ, FIXTURES, ROOT, WRONG_VALUES, as_public, load_script, with_value

API = "https://api.whatoblock.com/v1/ip/"
KEY = "test-key-0123456789"


@pytest.fixture
def wazuh(tmp_path, monkeypatch, clock):
    """The integration with its Wazuh paths in a temporary directory and a real analysisd socket."""
    module = load_script("custom_whatoblock", ROOT / "integrations" / "custom-whatoblock.py")
    monkeypatch.setattr(module, "LOG_FILE", str(tmp_path / "integrations.log"))
    monkeypatch.setattr(module, "is_public", as_public(module.is_public))
    monkeypatch.setattr(module, "CACHE_FILE", str(tmp_path / "whatoblock-cache.db"))
    monkeypatch.setattr(module, "SOCKET_ADDR", str(tmp_path / "queue"))
    monkeypatch.setattr(module.time, "time", clock.time)
    monkeypatch.setattr(module.time, "sleep", clock.sleep)
    queue = socket(AF_UNIX, SOCK_DGRAM)
    queue.bind(str(tmp_path / "queue"))
    queue.settimeout(1)
    (tmp_path / "whatoblock.key").write_text(KEY + "\n")

    class Wazuh:
        log = tmp_path / "integrations.log"
        script = module

        def run(self, alert, options=None):
            """Run the integration as integratord does, return the messages sent to analysisd."""
            alert_file = tmp_path / "custom-whatoblock-1.alert"
            if isinstance(alert, dict):
                alert_file.write_text(json.dumps(alert))
            else:
                shutil.copy(FIXTURES / "alerts" / alert, alert_file)
            options_file = ""
            if options is not None:
                options_file = str(tmp_path / "custom-whatoblock-1.options")
                (tmp_path / "custom-whatoblock-1.options").write_text(json.dumps(options) + "\n")
            module.main(
                [
                    "custom-whatoblock.py",
                    str(alert_file),
                    f"file:{tmp_path / 'whatoblock.key'}",
                    "",
                    "",
                    options_file,
                    "10",
                    "3",
                ]
            )
            messages = []
            queue.setblocking(False)
            try:
                while True:
                    messages.append(queue.recv(65536).decode())
            except BlockingIOError:
                pass
            return messages

    yield Wazuh()
    queue.close()


def event_of(message):
    header, _, body = message.partition("->whatoblock:")
    if not body:
        header, _, body = message.partition(":whatoblock:")
    return header, json.loads(body)


def test_malicious_from_the_manager(wazuh, api, answer):
    api.get(API + "203.0.113.96", json=answer("203.0.113.96.json"))
    (message,) = wazuh.run("sshd-manager.json")
    assert message.startswith("1:whatoblock:{")
    _, event = event_of(message)
    assert event["integration"] == "whatoblock"
    result = event["whatoblock"]
    assert result["lookup"] == "ok"
    assert result["verdict"] == "malicious"
    assert result["score"] == 88
    assert result["reasons"] == ["c2_server", "malicious_behaviour", "scanning"]
    assert result["valid_until"] == "2027-01-05T02:00:00Z"
    assert result["expired"] is False
    assert result["asn"] == 64496
    assert result["cached"] is False
    assert result["source"] == {
        "alert_id": "1797502321.4180",
        "rule": "5760",
        "description": "sshd: authentication failed.",
        "field": "data.srcip",
    }
    request = api.calls[0].request
    assert request.headers["X-API-Key"] == KEY
    assert request.headers["User-Agent"].startswith("whatoblock-wazuh/")
    assert KEY not in request.url


def test_agent_location_and_suspicious_past_valid_until(wazuh, api, answer):
    api.get(API + "203.0.113.165", json=answer("203.0.113.165.json"))
    (message,) = wazuh.run("sshd-agent.json")
    header, event = event_of(message)
    assert header == "1:[001] (web01) 192.168.1.20"
    assert event["whatoblock"]["verdict"] == "suspicious"
    assert event["whatoblock"]["earlier_reasons"] == ["c2_download", "malicious_behaviour"]
    assert event["whatoblock"]["expired"] is True


def test_suspicious_while_valid_until_lies_ahead(wazuh, api, answer):
    api.get(API + "203.0.113.64", json=answer("203.0.113.64.json"))
    (message,) = wazuh.run("suricata.json", options={"fields": ["data.srcip", "data.src_ip"]})
    _, event = event_of(message)
    assert event["whatoblock"]["verdict"] == "suspicious"
    assert event["whatoblock"]["expired"] is False
    assert event["whatoblock"]["source"]["field"] == "data.src_ip"


def test_ipv6_source_and_agent_address_escaped(wazuh, api, answer):
    body = answer("203.0.113.64.json")
    api.get(API + "2001:db8:4287::1", json=dict(body, ip="2001:db8:4287::1"))
    alert = json.loads((FIXTURES / "alerts" / "sshd-ipv6.json").read_text())
    alert["agent"]["ip"] = "2001:db8::20"
    (message,) = wazuh.run(alert)
    header, event = event_of(message)
    assert header == "1:[001] (web01) 2001|:db8|:|:20"
    assert event["whatoblock"]["ip"] == "2001:db8:4287::1"


@pytest.mark.parametrize(
    "fixture, verdict",
    [("198.51.100.11.json", "known_service"), ("198.51.100.129.json", "not_seen")],
)
def test_known_service_and_not_seen_are_sent_as_they_are(wazuh, api, answer, fixture, verdict):
    body = answer(fixture)
    api.get(API + "203.0.113.96", json=body)
    (message,) = wazuh.run("sshd-manager.json")
    _, event = event_of(message)
    assert event["whatoblock"]["verdict"] == verdict
    assert event["whatoblock"]["expired"] is False


def test_repeat_alerts_use_the_cache(wazuh, api, answer, clock):
    api.get(API + "203.0.113.96", json=answer("203.0.113.96.json"))
    wazuh.run("sshd-manager.json")
    (message,) = wazuh.run("sshd-manager.json")
    assert len(api.calls) == 1
    assert event_of(message)[1]["whatoblock"]["cached"] is True
    clock.now += 3601
    wazuh.run("sshd-manager.json")
    assert len(api.calls) == 2


def test_cache_ends_at_valid_until(wazuh, api, answer, clock):
    body = answer("203.0.113.64.json")
    body["valid_until"] = "2026-12-17T11:10:00Z"
    api.get(API + "203.0.113.165", json=body)
    wazuh.run("sshd-agent.json")
    clock.now += 601
    wazuh.run("sshd-agent.json")
    assert len(api.calls) == 2


def test_failed_lookup_is_never_a_verdict(wazuh, api):
    api.get(
        API + "203.0.113.96",
        status=401,
        json={
            "error": "unauthorized",
            "code": "unauthorized",
            "message": "Provided API key is not valid.",
        },
    )
    (message,) = wazuh.run("sshd-manager.json")
    result = event_of(message)[1]["whatoblock"]
    assert result["lookup"] == "failed"
    assert result["error"] == "unauthorized"
    assert "verdict" not in result
    log = wazuh.log.read_text()
    assert "unauthorized" in log
    assert KEY not in log


def test_quota_exhausted_skips_the_api_until_the_reset(wazuh, api, clock):
    api.get(
        API + "203.0.113.96",
        status=429,
        headers={"Retry-After": "3600"},
        json={
            "error": "quota_exhausted",
            "code": "quota_exhausted",
            "message": "The lookup allowance is used up. It resets at 2026-12-18T00:00:00Z.",
        },
    )
    wazuh.run("sshd-manager.json")
    (message,) = wazuh.run("sshd-agent.json")
    assert len(api.calls) == 1
    assert clock.slept == []
    assert event_of(message)[1]["whatoblock"] == {
        "lookup": "failed",
        "ip": "203.0.113.165",
        "error": "quota_exhausted",
        "source": {
            "alert_id": "1797502322.4790",
            "rule": "5760",
            "description": "sshd: authentication failed.",
            "field": "data.srcip",
        },
    }


def test_rate_limited_is_retried_once(wazuh, api, answer, clock):
    api.get(
        API + "203.0.113.96",
        status=429,
        headers={"Retry-After": "1"},
        json={
            "error": "rate_limited",
            "code": "rate_limited",
            "message": "Too many requests. Try again after the indicated delay.",
        },
    )
    api.get(API + "203.0.113.96", json=answer("203.0.113.96.json"))
    (message,) = wazuh.run("sshd-manager.json")
    assert clock.slept == [1]
    assert event_of(message)[1]["whatoblock"]["verdict"] == "malicious"


def test_unavailable_twice_is_a_failure(wazuh, api, clock):
    for _ in range(2):
        api.get(
            API + "203.0.113.96",
            status=503,
            headers={"Retry-After": "2"},
            json={"error": "unavailable", "code": "unavailable", "message": "Try again shortly."},
        )
    (message,) = wazuh.run("sshd-manager.json")
    assert clock.slept == [2]
    assert event_of(message)[1]["whatoblock"]["error"] == "unavailable"


def test_long_retry_after_is_not_waited_for(wazuh, api, clock):
    """integratord waits for each run: a long Retry-After makes the alert not checked at once."""
    api.get(
        API + "203.0.113.96",
        status=429,
        headers={"Retry-After": "60"},
        json={"error": "rate_limited", "code": "rate_limited", "message": "Too many addresses."},
    )
    (message,) = wazuh.run("sshd-manager.json")
    assert clock.slept == []
    assert len(api.calls) == 1
    assert event_of(message)[1]["whatoblock"]["error"] == "rate_limited"


@pytest.mark.parametrize(
    ("status", "body", "error", "pause"),
    [
        (401, {"error": "unauthorized"}, "unauthorized", 60),
        (403, {"error": "forbidden"}, "forbidden", 60),
        (500, "Internal Server Error", "http_500", 30),
        (502, "<html>Bad Gateway</html>", "http_502", 30),
        (200, '{"ip": "203.0', "bad_response", 30),
        (200, {"ip": "203.0.113.96"}, "bad_response", 30),
        (200, ["not", "an", "object"], "bad_response", 30),
    ],
)
def test_failures_pause_the_lookups(wazuh, api, clock, status, body, error, pause):
    """A failure every alert would meet is sent as not checked without calling the API again."""
    kwargs = {"json": body} if not isinstance(body, str) else {"body": body}
    api.get(API + "203.0.113.96", status=status, **kwargs)
    (first,) = wazuh.run("sshd-manager.json")
    (second,) = wazuh.run("sshd-agent.json")
    assert len(api.calls) == 1
    assert event_of(first)[1]["whatoblock"]["error"] == error
    assert event_of(second)[1]["whatoblock"]["lookup"] == "failed"
    assert event_of(second)[1]["whatoblock"]["error"] == error
    clock.now += pause
    api.get(API + "203.0.113.165", status=status, **kwargs)
    wazuh.run("sshd-agent.json")
    assert len(api.calls) == 2


def test_invalid_address_refusal_does_not_pause(wazuh, api, answer):
    api.get(API + "203.0.113.96", status=400, json={"error": "invalid_ip"})
    api.get(API + "203.0.113.165", json=answer("203.0.113.165.json"))
    (message,) = wazuh.run("sshd-manager.json")
    assert event_of(message)[1]["whatoblock"]["error"] == "invalid_ip"
    (message,) = wazuh.run("sshd-agent.json")
    assert event_of(message)[1]["whatoblock"]["lookup"] == "ok"


def test_quota_pause_of_version_1_0_0_is_honoured(wazuh, api, clock, tmp_path):
    """The 1.0.0 cache kept a used up allowance under the key quota_exhausted."""
    db = sqlite3.connect(tmp_path / "whatoblock-cache.db")
    db.execute("CREATE TABLE answers (key TEXT PRIMARY KEY, expires REAL, result TEXT)")
    db.execute("INSERT INTO answers VALUES ('quota_exhausted', ?, '{}')", (clock.now + 600,))
    db.commit()
    db.close()
    (message,) = wazuh.run("sshd-manager.json")
    assert len(api.calls) == 0
    assert event_of(message)[1]["whatoblock"]["error"] == "quota_exhausted"


def test_connect_timeout_is_named_and_retried_once(wazuh, api):
    for _ in range(2):
        api.get(API + "203.0.113.96", body=requests.exceptions.ConnectTimeout("connect timed out"))
    (message,) = wazuh.run("sshd-manager.json")
    assert len(api.calls) == 2
    assert event_of(message)[1]["whatoblock"]["error"] == "timeout"


def test_read_timeout_is_not_retried(wazuh, api):
    """The API counts a lookup it answers late: a second request could count it twice."""
    api.get(API + "203.0.113.96", body=requests.exceptions.ReadTimeout("read timed out"))
    (message,) = wazuh.run("sshd-manager.json")
    assert len(api.calls) == 1
    assert event_of(message)[1]["whatoblock"]["error"] == "timeout"


def test_whole_run_ends_by_the_deadline(wazuh, api, monkeypatch):
    """With little time left, no request and no wait is started."""
    module = wazuh.script
    start = module.time.monotonic()
    ticks = iter([start, start, start + 19.5])
    monkeypatch.setattr(module.time, "monotonic", lambda: next(ticks, start + 30))
    api.get(API + "203.0.113.96", body=requests.exceptions.ReadTimeout("read timed out"))
    (message,) = wazuh.run("sshd-manager.json")
    assert len(api.calls) == 1
    assert event_of(message)[1]["whatoblock"]["error"] == "timeout"


def test_ipv4_mapped_source_is_looked_up_as_ipv4(wazuh, api, answer):
    alert = json.loads((FIXTURES / "alerts" / "sshd-manager.json").read_text())
    alert["data"]["srcip"] = "::ffff:203.0.113.96"
    api.get(API + "203.0.113.96", json=answer("203.0.113.96.json"))
    (message,) = wazuh.run(alert)
    assert event_of(message)[1]["whatoblock"]["ip"] == "203.0.113.96"
    alert["data"]["srcip"] = "::ffff:10.0.0.1"
    assert wazuh.run(alert) == []


@pytest.mark.parametrize("alert", ["sshd-private.json", "syscheck.json", "whatoblock-event.json"])
def test_nothing_to_look_up(wazuh, api, alert):
    assert wazuh.run(alert) == []
    assert len(api.calls) == 0


def test_api_key_from_file_or_plain(tmp_path):
    module = load_script("custom_whatoblock_key", ROOT / "integrations" / "custom-whatoblock.py")
    assert module.read_api_key("abc") == "abc"
    (tmp_path / "k").write_text("from-file\n")
    assert module.read_api_key(f"file:{tmp_path / 'k'}") == "from-file"


def test_wrapper_runs_the_script_with_the_wazuh_python(tmp_path):
    """The shell wrapper finds the Python of the Wazuh installation it sits in."""
    ossec = tmp_path / "ossec"
    (ossec / "integrations").mkdir(parents=True)
    (ossec / "logs").mkdir()
    (ossec / "framework" / "python" / "bin").mkdir(parents=True)
    (ossec / "framework" / "python" / "bin" / "python3").symlink_to(sys.executable)
    for name in ("custom-whatoblock", "custom-whatoblock.py"):
        shutil.copy2(ROOT / "integrations" / name, ossec / "integrations" / name)
    alert = FIXTURES / "alerts" / "sshd-private.json"
    command = [str(ossec / "integrations" / "custom-whatoblock"), str(alert), KEY, "", "", "", "10"]
    assert subprocess.run(command, check=False).returncode == 0
    assert subprocess.run(command[:2], check=False).returncode == 2
    assert "wrong arguments" in (ossec / "logs" / "integrations.log").read_text()


def test_unreadable_key_file_is_sent_as_not_checked(wazuh, api, tmp_path):
    (tmp_path / "whatoblock.key").unlink()
    (message,) = wazuh.run("sshd-manager.json")
    assert len(api.calls) == 0
    assert event_of(message)[1]["whatoblock"]["error"] == "no_api_key"
    assert "cannot read the API key" in wazuh.log.read_text()


def test_redirect_is_not_followed_and_the_key_stays_with_the_api(wazuh, api, clock):
    """requests drops Authorization on a redirect to another host, but not X-API-Key."""
    api.get(
        API + "203.0.113.96",
        status=301,
        headers={"Location": "https://other.example/v1/ip/203.0.113.96"},
    )
    (first,) = wazuh.run("sshd-manager.json")
    (second,) = wazuh.run("sshd-agent.json")
    assert [call.request.url for call in api.calls] == [API + "203.0.113.96"]
    assert event_of(first)[1]["whatoblock"]["error"] == "http_301"
    assert event_of(second)[1]["whatoblock"]["error"] == "http_301"


def test_oversized_answer_is_a_bad_response(wazuh, api, answer, monkeypatch):
    monkeypatch.setattr(wazuh.script, "MAX_ANSWER_BYTES", 1000)
    api.get(API + "203.0.113.96", json=answer("203.0.113.96.json"))
    (message,) = wazuh.run("sshd-manager.json")
    assert event_of(message)[1]["whatoblock"]["error"] == "bad_response"


@pytest.mark.parametrize(
    "hook", ["http://api.whatoblock.com", "http://192.0.2.1:8080", "ftp://api.whatoblock.com"]
)
def test_plain_http_api_address_is_refused(wazuh, api, monkeypatch, hook):
    """The key would cross the network in clear text: nothing is sent, the alert is not checked."""
    monkeypatch.setattr(wazuh.script, "API_URL", hook)
    (message,) = wazuh.run("sshd-manager.json")
    assert len(api.calls) == 0
    assert event_of(message)[1]["whatoblock"]["error"] == "insecure_url"


def test_https_and_local_http_api_addresses_are_allowed(wazuh):
    allowed = wazuh.script.allowed_url
    assert allowed("https://api.whatoblock.com")
    assert allowed("http://127.0.0.1:8085")
    assert allowed("http://localhost:8085/")
    assert not allowed("http://mock:8080")


@pytest.mark.parametrize(
    ("status", "kwargs", "error"),
    [
        (500, {"json": {"error": "internal_error", "code": "internal_error"}}, "internal_error"),
        (502, {"json": {"code": "service_unavailable"}}, "service_unavailable"),
        (
            503,
            {"json": {"code": "service_unavailable"}, "headers": {"Retry-After": "30"}},
            "service_unavailable",
        ),
        (504, {"body": ""}, "http_504"),
        (403, {"json": {"error": "access_denied", "code": "access_denied"}}, "access_denied"),
        (403, {"body": "<html>Forbidden</html>"}, "http_403"),
    ],
)
def test_any_server_error_or_403_pauses_the_lookups(wazuh, api, clock, status, kwargs, error):
    """nginx and the CDN answer with codes of their own: the status decides the pause."""
    api.get(API + "203.0.113.96", status=status, **kwargs)
    (first,) = wazuh.run("sshd-manager.json")
    (second,) = wazuh.run("sshd-agent.json")
    assert len(api.calls) == 1
    assert event_of(first)[1]["whatoblock"]["error"] == error
    assert event_of(second)[1]["whatoblock"]["error"] == error


def _connection_error(reason):
    import urllib3

    return requests.exceptions.ConnectionError(
        urllib3.exceptions.MaxRetryError(None, "/v1/ip/203.0.113.96", reason)
    )


def test_connection_that_could_not_be_made_is_retried_once(wazuh, api):
    import urllib3

    refused = urllib3.exceptions.NewConnectionError(None, "Connection refused")
    for _ in range(2):
        api.get(API + "203.0.113.96", body=_connection_error(refused))
    (message,) = wazuh.run("sshd-manager.json")
    assert len(api.calls) == 2
    assert event_of(message)[1]["whatoblock"]["error"] == "connection_failed"


def test_connection_lost_after_sending_is_not_retried(wazuh, api):
    """The request may have reached the API and been counted: no second request."""
    import urllib3

    lost = urllib3.exceptions.ProtocolError("Connection aborted.", ConnectionResetError())
    api.get(API + "203.0.113.96", body=requests.exceptions.ConnectionError(lost))
    (message,) = wazuh.run("sshd-manager.json")
    assert len(api.calls) == 1
    assert event_of(message)[1]["whatoblock"]["error"] == "connection_failed"


@pytest.mark.parametrize(
    ("failure", "error"),
    [
        ("read_timeout", "timeout"),
        ("chunked", "connection_failed"),
    ],
)
def test_answer_that_breaks_off_while_read_is_not_retried(
    wazuh, api, answer, monkeypatch, failure, error
):
    """Headers arrived, then the body stalled or broke: the lookup was counted."""
    import urllib3

    def broken(response):
        if failure == "read_timeout":
            raise requests.exceptions.ConnectionError(
                urllib3.exceptions.ReadTimeoutError(None, None, "Read timed out.")
            )
        raise requests.exceptions.ChunkedEncodingError("Connection broken")

    monkeypatch.setattr(wazuh.script, "read_json", broken)
    api.get(API + "203.0.113.96", json=answer("203.0.113.96.json"))
    (message,) = wazuh.run("sshd-manager.json")
    assert len(api.calls) == 1
    assert event_of(message)[1]["whatoblock"]["error"] == error


def test_fresh_answer_past_valid_until_is_expired(wazuh, api, answer, clock):
    """Answers come from the latest snapshot, so a fresh one can be past its valid_until."""
    body = answer("203.0.113.96.json")
    clock.now = wazuh.script.parse_time(body["valid_until"]) + 3600
    api.get(API + "203.0.113.96", json=body)
    (message,) = wazuh.run("sshd-manager.json")
    result = event_of(message)[1]["whatoblock"]
    assert result["verdict"] == "malicious"
    assert result["expired"] is True and result["cached"] is False


@pytest.mark.parametrize("value", WRONG_VALUES, ids=repr)
@pytest.mark.parametrize("path", FIELDS_READ)
def test_wrong_type_in_any_field_read_is_held_for_an_hour(wazuh, api, answer, path, value):
    """No exception, an event for each alert, and one lookup for both alerts."""
    api.get(API + "203.0.113.96", json=with_value(answer("203.0.113.96.json"), path, value))
    first = wazuh.run("sshd-manager.json")
    second = wazuh.run("sshd-manager.json")
    assert len(api.calls) == 1
    assert len(first) == 1 and len(second) == 1
    result = event_of(second[0])[1]["whatoblock"]
    assert result["cached"] is True
    assert result.get("error") in (None, "bad_response")


@pytest.mark.parametrize("verdict", ["malicious", "suspicious"])
def test_listed_verdict_without_valid_until_is_a_bad_response(wazuh, api, answer, verdict):
    body = dict(answer("203.0.113.96.json"), verdict=verdict, valid_until=None)
    api.get(API + "203.0.113.96", json=body)
    (message,) = wazuh.run("sshd-manager.json")
    assert event_of(message)[1]["whatoblock"]["error"] == "bad_response"
