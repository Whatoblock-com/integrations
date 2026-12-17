import json
import shutil
import subprocess
import sys
from socket import AF_UNIX, SOCK_DGRAM, socket

import pytest
from conftest import FIXTURES, ROOT, load_script

API = "https://api.whatoblock.com/v1/ip/"
KEY = "test-key-0123456789"


@pytest.fixture
def wazuh(tmp_path, monkeypatch, clock):
    """The integration with its Wazuh paths in a temporary directory and a real analysisd socket."""
    module = load_script("custom_whatoblock", ROOT / "integrations" / "custom-whatoblock.py")
    monkeypatch.setattr(module, "LOG_FILE", str(tmp_path / "integrations.log"))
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
    api.get(API + "222.140.182.96", json=answer("222.140.182.96.json"))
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
    assert result["asn"] == 4837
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
    api.get(API + "136.158.30.165", json=answer("136.158.30.165.json"))
    (message,) = wazuh.run("sshd-agent.json")
    header, event = event_of(message)
    assert header == "1:[001] (web01) 192.168.1.20"
    assert event["whatoblock"]["verdict"] == "suspicious"
    assert event["whatoblock"]["earlier_reasons"] == ["c2_download", "malicious_behaviour"]
    assert event["whatoblock"]["expired"] is True


def test_suspicious_while_valid_until_lies_ahead(wazuh, api, answer):
    api.get(API + "23.191.200.64", json=answer("23.191.200.64.json"))
    (message,) = wazuh.run("suricata.json", options={"fields": ["data.srcip", "data.src_ip"]})
    _, event = event_of(message)
    assert event["whatoblock"]["verdict"] == "suspicious"
    assert event["whatoblock"]["expired"] is False
    assert event["whatoblock"]["source"]["field"] == "data.src_ip"


def test_ipv6_source_and_agent_address_escaped(wazuh, api, answer):
    body = answer("23.191.200.64.json")
    api.get(API + "2605:a140:2087:4287::1", json=dict(body, ip="2605:a140:2087:4287::1"))
    alert = json.loads((FIXTURES / "alerts" / "sshd-ipv6.json").read_text())
    alert["agent"]["ip"] = "2001:db8::20"
    (message,) = wazuh.run(alert)
    header, event = event_of(message)
    assert header == "1:[001] (web01) 2001|:db8|:|:20"
    assert event["whatoblock"]["ip"] == "2605:a140:2087:4287::1"


@pytest.mark.parametrize(
    "fixture, verdict",
    [("1.1.1.1.json", "known_service"), ("193.0.14.129.json", "not_seen")],
)
def test_known_service_and_not_seen_are_sent_as_they_are(wazuh, api, answer, fixture, verdict):
    body = answer(fixture)
    api.get(API + "222.140.182.96", json=body)
    (message,) = wazuh.run("sshd-manager.json")
    _, event = event_of(message)
    assert event["whatoblock"]["verdict"] == verdict
    assert event["whatoblock"]["expired"] is False


def test_repeat_alerts_use_the_cache(wazuh, api, answer, clock):
    api.get(API + "222.140.182.96", json=answer("222.140.182.96.json"))
    wazuh.run("sshd-manager.json")
    (message,) = wazuh.run("sshd-manager.json")
    assert len(api.calls) == 1
    assert event_of(message)[1]["whatoblock"]["cached"] is True
    clock.now += 3601
    wazuh.run("sshd-manager.json")
    assert len(api.calls) == 2


def test_cache_ends_at_valid_until(wazuh, api, answer, clock):
    body = answer("23.191.200.64.json")
    body["valid_until"] = "2026-12-17T11:10:00Z"
    api.get(API + "136.158.30.165", json=body)
    wazuh.run("sshd-agent.json")
    clock.now += 601
    wazuh.run("sshd-agent.json")
    assert len(api.calls) == 2


def test_failed_lookup_is_never_a_verdict(wazuh, api):
    api.get(
        API + "222.140.182.96",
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
        API + "222.140.182.96",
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
        "ip": "136.158.30.165",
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
        API + "222.140.182.96",
        status=429,
        headers={"Retry-After": "1"},
        json={
            "error": "rate_limited",
            "code": "rate_limited",
            "message": "Too many requests. Try again after the indicated delay.",
        },
    )
    api.get(API + "222.140.182.96", json=answer("222.140.182.96.json"))
    (message,) = wazuh.run("sshd-manager.json")
    assert clock.slept == [1]
    assert event_of(message)[1]["whatoblock"]["verdict"] == "malicious"


def test_unavailable_twice_is_a_failure(wazuh, api, clock):
    for _ in range(2):
        api.get(
            API + "222.140.182.96",
            status=503,
            headers={"Retry-After": "5"},
            json={"error": "unavailable", "code": "unavailable", "message": "Try again shortly."},
        )
    (message,) = wazuh.run("sshd-manager.json")
    assert clock.slept == [5]
    assert event_of(message)[1]["whatoblock"]["error"] == "unavailable"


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
