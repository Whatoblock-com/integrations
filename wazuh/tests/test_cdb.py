import fcntl
import gzip
import json
import os
import time

import pytest
from conftest import FIXTURES, ROOT, load_script

API = "https://api.whatoblock.com/v1/ip"
WAZUH_API = "https://localhost:55000"


@pytest.fixture
def cdb(tmp_path, monkeypatch, clock, api):
    module = load_script("whatoblock_cdb", ROOT / "cdb" / "whatoblock-cdb.py")
    monkeypatch.setattr(module.time, "time", clock.time)
    monkeypatch.setattr(module.time, "sleep", clock.sleep)
    (tmp_path / "lists").mkdir()
    (tmp_path / "whatoblock.key").write_text("test-key\n")

    class Cdb:
        alerts = tmp_path / "alerts.json"
        list = tmp_path / "lists" / "whatoblock"
        state = tmp_path / "whatoblock-cdb.json"

        def add_alerts(self, *addresses):
            alert = json.loads((FIXTURES / "alerts" / "sshd-manager.json").read_text())
            with self.alerts.open("a") as f:
                for address in addresses:
                    alert["data"]["srcip"] = address
                    f.write(json.dumps(alert) + "\n")

        def run(self, *extra):
            return module.main(
                [
                    "--alerts",
                    str(self.alerts),
                    "--list",
                    str(self.list),
                    "--state",
                    str(self.state),
                    "--api-key-file",
                    str(tmp_path / "whatoblock.key"),
                    *extra,
                ]
            )

        def sent(self, call):
            return json.loads(api.calls[call].request.body)["ips"]

    return Cdb()


@pytest.fixture
def batch(answer):
    body = answer("batch.json")
    # The recorded batch also held an invalid entry, which the builder never sends.
    body["errors"] = []
    return body


ADDRESSES = [
    "222.140.182.96",
    "180.232.224.10",
    "23.191.200.64",
    "136.158.30.165",
    "2605:a140:2087:4287::1",
    "1.1.1.1",
    "178.129.134.55",
]


def test_list_holds_current_verdicts(cdb, api, batch):
    api.post(API, json=batch)
    cdb.add_alerts(*ADDRESSES, "10.0.0.5", "222.140.182.96")
    assert cdb.run() == 0
    assert cdb.sent(0) == ADDRESSES
    assert cdb.list.read_text() == (
        "1.1.1.1:known_service\n"
        "180.232.224.10:malicious\n"
        "222.140.182.96:malicious\n"
        "23.191.200.64:suspicious\n"
    )
    assert api.calls[0].request.headers["X-API-Key"] == "test-key"


def test_ipv6_keys_are_quoted(cdb, api, batch):
    entry = next(e for e in batch["results"] if e["ip"] == "2605:a140:2087:4287::1")
    entry.update(verdict="malicious", valid_until="2026-12-20T00:00:00Z")
    api.post(API, json=batch)
    cdb.add_alerts("2605:a140:2087:4287::1")
    cdb.run()
    assert '"2605:a140:2087:4287::1":malicious\n' in cdb.list.read_text()


def test_only_new_alerts_are_read(cdb, api, batch, clock):
    api.post(API, json=batch)
    cdb.add_alerts("222.140.182.96")
    cdb.run()
    clock.now += 7200
    cdb.add_alerts("180.232.224.10")
    cdb.run()
    assert cdb.sent(1) == ["180.232.224.10"]


def test_an_address_is_looked_up_again_only_after_an_hour(cdb, api, batch, clock):
    api.post(API, json=batch)
    cdb.add_alerts("222.140.182.96")
    cdb.run()
    clock.now += 1800
    cdb.add_alerts("222.140.182.96")
    cdb.run()
    assert len(api.calls) == 1
    clock.now += 1801
    cdb.add_alerts("222.140.182.96")
    cdb.run()
    assert len(api.calls) == 2


def test_rotated_alerts_file_is_read_from_the_start(cdb, api, batch, clock):
    api.post(API, json=batch)
    cdb.add_alerts(*ADDRESSES)
    cdb.run()
    cdb.alerts.unlink()
    clock.now += 7200
    cdb.add_alerts("180.232.224.10")
    cdb.run()
    assert cdb.sent(1) == ["180.232.224.10"]


def test_half_written_line_waits_for_the_next_run(cdb, api, batch, clock):
    api.post(API, json=batch)
    cdb.add_alerts("222.140.182.96")
    with cdb.alerts.open("a") as f:
        f.write('{"data": {"srcip": "45.65')
    cdb.run()
    assert cdb.sent(0) == ["222.140.182.96"]
    with cdb.alerts.open("a") as f:
        f.write('.158.232"}}\n')
    cdb.run()
    assert cdb.sent(1) == ["45.65.158.232"]


def test_entries_leave_the_list_when_valid_until_passes(cdb, api, batch, clock):
    api.post(API, json=batch)
    cdb.add_alerts(*ADDRESSES)
    cdb.run()
    clock.now += 4 * 86400 + 3600  # 21 December 12:00: 180.232.224.10 ended at 06:00
    cdb.run()
    assert cdb.list.read_text() == ("222.140.182.96:malicious\n23.191.200.64:suspicious\n")
    state = json.loads(cdb.state.read_text())
    assert set(state["addresses"]) == {"222.140.182.96", "23.191.200.64"}


def test_unchecked_addresses_keep_their_line_and_are_tried_again(cdb, api, batch, answer, clock):
    api.post(API, json=batch)
    cdb.add_alerts(*ADDRESSES)
    cdb.run()
    before = cdb.list.read_text()
    api.post(API, json=answer("batch-quota-partway.json"))
    clock.now += 3601
    cdb.add_alerts("222.140.182.96", "23.191.200.64", "136.158.30.165", "1.1.1.1")
    assert cdb.run() == 2
    assert cdb.list.read_text() == before
    assert json.loads(cdb.state.read_text())["pending"] == ["136.158.30.165", "1.1.1.1"]
    api.post(API, json=batch)
    clock.now += 600
    cdb.run()
    assert cdb.sent(2) == ["136.158.30.165", "1.1.1.1"]


def test_api_failure_keeps_the_list(cdb, api, batch, clock):
    api.post(API, json=batch)
    cdb.add_alerts(*ADDRESSES)
    cdb.run()
    before = cdb.list.read_text()
    api.post(
        API,
        status=401,
        json={
            "error": "unauthorized",
            "code": "unauthorized",
            "message": "Provided API key is not valid.",
        },
    )
    clock.now += 3601
    cdb.add_alerts("222.140.182.96")
    assert cdb.run() == 2
    assert cdb.list.read_text() == before


def test_rate_limited_batch_is_retried_with_the_same_idempotency_key(cdb, api, batch, clock):
    api.post(
        API,
        status=429,
        headers={"Retry-After": "2"},
        json={
            "error": "rate_limited",
            "code": "rate_limited",
            "message": "Too many requests. Try again after the indicated delay.",
        },
    )
    api.post(API, json=batch)
    cdb.add_alerts("222.140.182.96")
    assert cdb.run() == 0
    assert clock.slept == [2]
    keys = {call.request.headers["Idempotency-Key"] for call in api.calls}
    assert len(keys) == 1


def test_batches_follow_batch_size(cdb, api, batch):
    api.post(API, json=batch)
    cdb.add_alerts(*[f"222.140.{i // 200}.{i % 200}" for i in range(120)])
    cdb.run("--batch-size", "50")
    assert [len(cdb.sent(i)) for i in range(3)] == [50, 50, 20]


def test_reload_only_when_the_list_changed(cdb, api, batch, clock, monkeypatch):
    monkeypatch.setenv("WAZUH_API_USER", "wazuh-wui")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "secret")
    api.post(API, json=batch)
    api.post(f"{WAZUH_API}/security/user/authenticate", body="jwt-token")
    api.put(
        f"{WAZUH_API}/manager/analysisd/reload",
        json={
            "data": {
                "affected_items": [
                    {"name": "manager", "msg": "Ruleset reload request sent successfully."}
                ],
                "total_affected_items": 1,
                "total_failed_items": 0,
                "failed_items": [],
            },
            "message": "Reload request sent to all specified nodes",
            "error": 0,
        },
    )
    cdb.add_alerts(*ADDRESSES)
    cdb.run("--reload")
    reload = api.calls[2].request
    assert reload.headers["Authorization"] == "Bearer jwt-token"
    assert "raw=true" in api.calls[1].request.url
    clock.now += 600
    cdb.run("--reload")
    assert len(api.calls) == 3


def test_failed_reload_is_tried_again(cdb, api, batch, clock, monkeypatch):
    monkeypatch.setenv("WAZUH_API_USER", "wazuh-wui")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "wrong")
    api.post(API, json=batch)
    api.post(f"{WAZUH_API}/security/user/authenticate", status=401, json={"title": "Unauthorized"})
    cdb.add_alerts(*ADDRESSES)
    assert cdb.run("--reload") == 1
    clock.now += 600
    assert cdb.run("--reload") == 1
    assert len(api.calls) == 3


def test_reload_needs_api_credentials(cdb, monkeypatch, capsys):
    monkeypatch.delenv("WAZUH_API_USER", raising=False)
    with pytest.raises(SystemExit):
        cdb.run("--reload")
    assert "WAZUH_API_USER" in capsys.readouterr().err


def test_batches_are_paced(cdb, api, batch, clock):
    """The API takes about one request a second: batches are never sent back to back."""
    api.post(API, json=batch)
    cdb.add_alerts(*[f"222.140.{i // 200}.{i % 200}" for i in range(120)])
    cdb.run("--batch-size", "50")
    assert len(api.calls) == 3
    assert len(clock.slept) == 2
    assert all(1 < seconds <= 1.1 for seconds in clock.slept)


@pytest.mark.parametrize(
    "body",
    ['{"results": [', '{"error": "unexpected"}', "[]", '{"results": [{"verdict": "malicious"}]}'],
)
def test_unexpected_answer_keeps_the_list(cdb, api, batch, clock, body):
    api.post(API, json=batch)
    cdb.add_alerts(*ADDRESSES)
    cdb.run()
    before = cdb.list.read_text()
    api.post(API, body=body, content_type="application/json")
    clock.now += 3601
    cdb.add_alerts("222.140.182.96")
    assert cdb.run() == 2
    assert cdb.list.read_text() == before
    assert json.loads(cdb.state.read_text())["pending"] == ["222.140.182.96"]


def test_server_errors_are_retried_then_kept_for_the_next_run(cdb, api, clock):
    for _ in range(3):
        api.post(API, status=502, body="<html>Bad Gateway</html>")
    cdb.add_alerts("222.140.182.96")
    assert cdb.run() == 2
    assert len(api.calls) == 3
    assert json.loads(cdb.state.read_text())["pending"] == ["222.140.182.96"]


def test_ipv4_mapped_address_is_listed_as_the_alert_wrote_it(cdb, api, batch):
    api.post(API, json=batch)
    cdb.add_alerts("::ffff:222.140.182.96", "::ffff:10.0.0.1")
    cdb.run()
    assert cdb.sent(0) == ["222.140.182.96"]
    assert cdb.list.read_text() == '"::ffff:222.140.182.96":malicious\n'


def test_api_url_option(cdb, api, batch):
    api.post("http://127.0.0.1:8080/v1/ip", json=batch)
    cdb.add_alerts("222.140.182.96")
    assert cdb.run("--api-url", "http://127.0.0.1:8080/") == 0


def test_a_second_run_at_the_same_time_stops(cdb, api, capsys):
    with open(f"{cdb.state}.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cdb.add_alerts("222.140.182.96")
        assert cdb.run() == 3
    assert len(api.calls) == 0
    assert "in progress" in capsys.readouterr().err


@pytest.mark.parametrize("compressed", [False, True])
def test_rest_of_the_day_is_read_after_midnight(cdb, api, batch, clock, compressed):
    """Wazuh keeps alerts.json as a hard link to the dated file and starts a new one at midnight."""
    api.post(API, json=batch)
    day = time.localtime(clock.now)
    dated = cdb.alerts.parent / str(day.tm_year) / "Dec" / f"ossec-alerts-{day.tm_mday:02d}.json"
    dated.parent.mkdir(parents=True)
    cdb.add_alerts("222.140.182.96")
    os.link(cdb.alerts, dated)
    cdb.run()
    cdb.add_alerts("180.232.224.10")  # written after the run, before midnight
    clock.now += 13 * 3600 + 600  # 18 December 00:10
    cdb.alerts.unlink()
    cdb.add_alerts("23.191.200.64")  # the new day
    new_day = time.localtime(clock.now)
    new_dated = dated.parent / f"ossec-alerts-{new_day.tm_mday:02d}.json"
    os.link(cdb.alerts, new_dated)
    if compressed:
        dated.with_name(dated.name + ".gz").write_bytes(gzip.compress(dated.read_bytes()))
        dated.unlink()
    cdb.run()
    assert cdb.sent(1) == ["180.232.224.10", "23.191.200.64"]


def test_no_batch_is_sent_after_the_allowance_ran_out(cdb, api, answer):
    api.post(API, json=answer("batch-quota-partway.json"))
    cdb.add_alerts("222.140.182.96", "23.191.200.64", "136.158.30.165", "1.1.1.1", "8.8.8.8")
    assert cdb.run("--batch-size", "4") == 2
    assert len(api.calls) == 1
    pending = json.loads(cdb.state.read_text())["pending"]
    assert pending == ["136.158.30.165", "1.1.1.1", "8.8.8.8"]
