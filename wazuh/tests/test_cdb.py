import fcntl
import gzip
import json
import os
import time

import pytest
from conftest import (
    API_ROUTING,
    FIELDS_READ,
    FIXTURES,
    ROOT,
    WRONG_VALUES,
    as_public,
    load_script,
    with_value,
)

API = "https://api.whatoblock.com/v1/ip"
WAZUH_API = "https://localhost:55000"


@pytest.fixture
def cdb(tmp_path, monkeypatch, clock, api):
    module = load_script("whatoblock_cdb", ROOT / "cdb" / "whatoblock-cdb.py")
    monkeypatch.setattr(module, "is_public", as_public(module.is_public))
    monkeypatch.setattr(module.time, "time", clock.time)
    monkeypatch.setattr(module.time, "sleep", clock.sleep)
    (tmp_path / "lists").mkdir()
    (tmp_path / "whatoblock.key").write_text("test-key\n")

    class Cdb:
        script = module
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
    "203.0.113.96",
    "203.0.113.224",
    "203.0.113.64",
    "203.0.113.165",
    "2001:db8:4287::1",
    "198.51.100.11",
    "198.51.100.134",
]

# 120 documentation addresses, which as_public lets the tests treat as public.
PACING_ADDRESSES = [f"198.51.100.{i}" for i in range(120)]


def test_list_holds_current_verdicts(cdb, api, batch):
    api.post(API, json=batch)
    cdb.add_alerts(*ADDRESSES, "10.0.0.5", "203.0.113.96")
    assert cdb.run() == 0
    assert cdb.sent(0) == ADDRESSES
    assert cdb.list.read_text() == (
        "198.51.100.11:known_service\n"
        "203.0.113.224:malicious\n"
        "203.0.113.64:suspicious\n"
        "203.0.113.96:malicious\n"
    )
    assert api.calls[0].request.headers["X-API-Key"] == "test-key"


def test_ipv6_keys_are_quoted(cdb, api, batch):
    entry = next(e for e in batch["results"] if e["ip"] == "2001:db8:4287::1")
    entry.update(verdict="malicious", valid_until="2026-12-20T00:00:00Z")
    api.post(API, json=batch)
    cdb.add_alerts("2001:db8:4287::1")
    cdb.run()
    assert '"2001:db8:4287::1":malicious\n' in cdb.list.read_text()


def test_only_new_alerts_are_read(cdb, api, batch, clock):
    api.post(API, json=batch)
    cdb.add_alerts("203.0.113.96")
    cdb.run()
    clock.now += 7200
    cdb.add_alerts("203.0.113.224")
    cdb.run()
    assert cdb.sent(1) == ["203.0.113.224"]


def test_an_address_is_looked_up_again_only_after_an_hour(cdb, api, batch, clock):
    api.post(API, json=batch)
    cdb.add_alerts("203.0.113.96")
    cdb.run()
    clock.now += 1800
    cdb.add_alerts("203.0.113.96")
    cdb.run()
    assert len(api.calls) == 1
    clock.now += 1801
    cdb.add_alerts("203.0.113.96")
    cdb.run()
    assert len(api.calls) == 2


def test_rotated_alerts_file_is_read_from_the_start(cdb, api, batch, clock):
    api.post(API, json=batch)
    cdb.add_alerts(*ADDRESSES)
    cdb.run()
    cdb.alerts.unlink()
    clock.now += 7200
    cdb.add_alerts("203.0.113.224")
    cdb.run()
    assert cdb.sent(1) == ["203.0.113.224"]


def test_half_written_line_waits_for_the_next_run(cdb, api, batch, clock):
    api.post(API, json=batch)
    cdb.add_alerts("203.0.113.96")
    with cdb.alerts.open("a") as f:
        f.write('{"data": {"srcip": "203.0')
    cdb.run()
    assert cdb.sent(0) == ["203.0.113.96"]
    with cdb.alerts.open("a") as f:
        f.write('.113.232"}}\n')
    cdb.run()
    assert cdb.sent(1) == ["203.0.113.232"]


def test_entries_leave_the_list_when_valid_until_passes(cdb, api, batch, clock):
    api.post(API, json=batch)
    cdb.add_alerts(*ADDRESSES)
    cdb.run()
    clock.now += 4 * 86400 + 3600  # 21 December 12:00: 203.0.113.224 ended at 06:00
    cdb.run()
    assert cdb.list.read_text() == ("203.0.113.64:suspicious\n203.0.113.96:malicious\n")
    state = json.loads(cdb.state.read_text())
    assert set(state["addresses"]) == {"203.0.113.96", "203.0.113.64"}


def test_unchecked_addresses_keep_their_line_and_are_tried_again(cdb, api, batch, answer, clock):
    api.post(API, json=batch)
    cdb.add_alerts(*ADDRESSES)
    cdb.run()
    before = cdb.list.read_text()
    api.post(API, json=answer("batch-quota-partway.json"))
    clock.now += 3601
    cdb.add_alerts("203.0.113.96", "203.0.113.64", "203.0.113.165", "198.51.100.11")
    assert cdb.run() == 2
    assert cdb.list.read_text() == before
    assert json.loads(cdb.state.read_text())["pending"] == ["203.0.113.165", "198.51.100.11"]
    api.post(API, json=batch)
    clock.now += 600
    cdb.run()
    assert cdb.sent(2) == ["203.0.113.165", "198.51.100.11"]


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
    cdb.add_alerts("203.0.113.96")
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
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 0
    assert clock.slept == [2]
    keys = {call.request.headers["Idempotency-Key"] for call in api.calls}
    assert len(keys) == 1


def test_batches_follow_batch_size(cdb, api, batch):
    api.post(API, json=batch)
    cdb.add_alerts(*PACING_ADDRESSES)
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
    cdb.add_alerts(*PACING_ADDRESSES)
    cdb.run("--batch-size", "50")
    assert len(api.calls) == 3
    assert len(clock.slept) == 2
    assert all(1 < seconds <= 1.1 for seconds in clock.slept)


@pytest.mark.parametrize(
    "body",
    ['{"results": [', '{"error": "unexpected"}', "[]"],
)
def test_unexpected_answer_keeps_the_list(cdb, api, batch, clock, body):
    """A 200 that cannot be used was counted: held for an hour, not sent again next run."""
    api.post(API, json=batch)
    cdb.add_alerts(*ADDRESSES)
    cdb.run()
    before = cdb.list.read_text()
    api.post(API, body=body, content_type="application/json")
    clock.now += 3601
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 2
    assert cdb.list.read_text() == before
    state = json.loads(cdb.state.read_text())
    assert state["pending"] == []
    assert state["refused"] == {"203.0.113.96": clock.now}
    cdb.add_alerts("203.0.113.96")
    cdb.run()
    assert len(api.calls) == 2


def test_server_errors_are_retried_then_kept_for_the_next_run(cdb, api, clock):
    for _ in range(3):
        api.post(API, status=502, body="<html>Bad Gateway</html>")
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 2
    assert len(api.calls) == 3
    assert json.loads(cdb.state.read_text())["pending"] == ["203.0.113.96"]


def test_ipv4_mapped_address_is_listed_as_the_alert_wrote_it(cdb, api, batch):
    api.post(API, json=batch)
    cdb.add_alerts("::ffff:203.0.113.96", "::ffff:10.0.0.1")
    cdb.run()
    assert cdb.sent(0) == ["203.0.113.96"]
    assert cdb.list.read_text() == '"::ffff:203.0.113.96":malicious\n'


def test_api_url_option(cdb, api, batch):
    api.post("http://127.0.0.1:8080/v1/ip", json=batch)
    cdb.add_alerts("203.0.113.96")
    assert cdb.run("--api-url", "http://127.0.0.1:8080/") == 0


def test_a_second_run_at_the_same_time_stops(cdb, api, capsys):
    with open(f"{cdb.state}.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cdb.add_alerts("203.0.113.96")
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
    cdb.add_alerts("203.0.113.96")
    os.link(cdb.alerts, dated)
    cdb.run()
    cdb.add_alerts("203.0.113.224")  # written after the run, before midnight
    clock.now += 13 * 3600 + 600  # 18 December 00:10
    cdb.alerts.unlink()
    cdb.add_alerts("203.0.113.64")  # the new day
    new_day = time.localtime(clock.now)
    new_dated = dated.parent / f"ossec-alerts-{new_day.tm_mday:02d}.json"
    os.link(cdb.alerts, new_dated)
    if compressed:
        dated.with_name(dated.name + ".gz").write_bytes(gzip.compress(dated.read_bytes()))
        dated.unlink()
    cdb.run()
    assert cdb.sent(1) == ["203.0.113.224", "203.0.113.64"]


def test_no_batch_is_sent_after_the_allowance_ran_out(cdb, api, answer):
    api.post(API, json=answer("batch-quota-partway.json"))
    cdb.add_alerts(
        "203.0.113.96", "203.0.113.64", "203.0.113.165", "198.51.100.11", "198.51.100.88"
    )
    assert cdb.run("--batch-size", "4") == 2
    assert len(api.calls) == 1
    pending = json.loads(cdb.state.read_text())["pending"]
    assert pending == ["203.0.113.165", "198.51.100.11", "198.51.100.88"]


def test_redirect_is_not_followed_and_the_key_stays_with_the_api(cdb, api, capsys):
    """requests drops Authorization on a redirect to another host, but not X-API-Key."""
    api.post(API, status=301, headers={"Location": "https://other.example/v1/ip"})
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 2
    assert [call.request.url for call in api.calls] == [API]
    assert "http_301" in capsys.readouterr().err


def test_oversized_answer_is_a_bad_response(cdb, api, batch, monkeypatch):
    monkeypatch.setattr(cdb.script, "MAX_BYTES_PER_ADDRESS", 100)
    api.post(API, json=batch)
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 2
    state = json.loads(cdb.state.read_text())
    # Answered with 200, so counted: held for an hour.
    assert state["pending"] == [] and "203.0.113.96" in state["refused"]


def test_plain_http_api_url_is_refused(cdb, api):
    cdb.add_alerts("203.0.113.96")
    with pytest.raises(SystemExit) as stop:
        cdb.run("--api-url", "http://api.whatoblock.com")
    assert stop.value.code == 2
    assert len(api.calls) == 0


def test_bad_gateway_without_retry_after_backs_off(cdb, api, batch, clock):
    api.post(API, status=502, body="<html>Bad Gateway</html>")
    api.post(API, status=504, body="")
    api.post(API, json=batch)
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 0
    assert clock.slept[-2:] == [30, 30]


@pytest.mark.parametrize("which", ["missing alerts", "alerts is a directory", "missing key"])
def test_unreadable_input_file_is_one_line_and_exit_4(cdb, api, tmp_path, capsys, which):
    cdb.add_alerts("203.0.113.96")
    if which == "missing alerts":
        cdb.alerts.unlink()
    elif which == "alerts is a directory":
        cdb.alerts.unlink()
        cdb.alerts.mkdir()
    else:
        (tmp_path / "whatoblock.key").unlink()
    assert cdb.run() == 4
    err = capsys.readouterr().err
    assert err.startswith("cannot read ") and err.count("\n") == 1
    assert "Traceback" not in err
    assert len(api.calls) == 0
    assert not cdb.list.exists()


MALFORMED = [
    {"valid_until": "garbage"},
    {"valid_until": 5},
    {"reasons": None},
    {"reasons": "scanning"},
    {"reasons": [1]},
    {"score": "88"},
    {"score": True},
    {"verdict": "weird"},
    {"ip": None},
]


@pytest.mark.parametrize("change", MALFORMED)
def test_malformed_entry_is_not_checked_and_asked_again_after_an_hour(
    cdb, api, batch, clock, capsys, change
):
    """The lookup was counted: the next runs within the hour do not ask again for it."""
    good = [entry for entry in batch["results"] if entry["ip"] == "203.0.113.64"][0]
    bad = dict([entry for entry in batch["results"] if entry["ip"] == "203.0.113.96"][0])
    bad.update(change)
    if change.get("ip", "") is None:
        bad.pop("input", None)
    api.post(API, json=dict(batch, results=[bad, good]))
    cdb.add_alerts("203.0.113.96", "203.0.113.64")
    assert cdb.run() == 2
    out = capsys.readouterr()
    assert "Traceback" not in out.err
    assert json.loads(out.out)["errors"] == ["bad_response"]
    state = json.loads(cdb.state.read_text())
    assert "203.0.113.64" in state["addresses"]
    assert "203.0.113.96" not in state["addresses"]
    assert state["pending"] == []
    assert set(state["refused"]) == {"203.0.113.96"}
    assert cdb.list.read_text() == "203.0.113.64:suspicious\n"
    clock.now += 1800
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 0
    assert len(api.calls) == 1
    clock.now += 1801
    api.post(API, json=dict(batch, results=[good | {"ip": "203.0.113.96"}]))
    cdb.add_alerts("203.0.113.96")
    cdb.run()
    assert cdb.sent(1) == ["203.0.113.96"]


def test_entry_missing_from_the_answer_is_not_asked_every_run(cdb, api, batch):
    api.post(API, json=dict(batch, results=[]))
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 2
    state = json.loads(cdb.state.read_text())
    assert state["pending"] == [] and list(state["refused"]) == ["203.0.113.96"]


def test_old_state_without_refused_is_read(cdb, api, batch):
    cdb.state.write_text(json.dumps({"alerts": {}, "addresses": {}, "pending": []}))
    api.post(API, json=batch)
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 0


def test_batch_too_large_is_split_down_to_single_addresses(cdb, api, batch):
    too_large = {"error": "batch_too_large", "code": "batch_too_large", "message": "Too many."}
    api.post(API, status=413, json=too_large)  # 4 addresses
    api.post(API, status=413, json=too_large)  # first 2
    api.post(API, json=batch)  # 203.0.113.96
    api.post(API, status=413, body="<html>413</html>")  # 203.0.113.64, still too large
    api.post(API, json=batch)  # last 2
    cdb.add_alerts("203.0.113.96", "203.0.113.64", "203.0.113.165", "198.51.100.11")
    assert cdb.run("--batch-size", "4") == 2
    sizes = [len(json.loads(call.request.body)["ips"]) for call in api.calls]
    assert sizes == [4, 2, 1, 1, 2]
    keys = [call.request.headers["Idempotency-Key"] for call in api.calls]
    assert len(set(keys)) == 5
    state = json.loads(cdb.state.read_text())
    assert state["pending"] == ["203.0.113.64"]
    assert "203.0.113.96" in state["addresses"] and "198.51.100.11" in state["addresses"]


@pytest.mark.parametrize("value", WRONG_VALUES, ids=repr)
@pytest.mark.parametrize("path", FIELDS_READ)
def test_wrong_type_in_any_field_read_is_not_asked_again_within_the_hour(
    cdb, api, batch, answer, clock, capsys, path, value
):
    entry = with_value(answer("203.0.113.96.json"), path, value)
    api.post(API, json=dict(batch, results=[entry]))
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() in (0, 2)
    assert "Traceback" not in capsys.readouterr().err
    clock.now += 1800
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 0
    assert len(api.calls) == 1


@pytest.mark.parametrize("verdict", ["malicious", "suspicious"])
def test_listed_verdict_without_valid_until_is_not_checked(cdb, api, batch, answer, verdict):
    entry = dict(answer("203.0.113.96.json"), verdict=verdict, valid_until=None)
    api.post(API, json=dict(batch, results=[entry]))
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 2
    assert list(json.loads(cdb.state.read_text())["refused"]) == ["203.0.113.96"]


@pytest.mark.parametrize(("value", "expected"), API_ROUTING)
def test_addresses_are_judged_as_the_api_judges_them(value, expected):
    """Without the test stand ins: the address the API would look up, or None."""
    module = load_script("whatoblock_cdb_routing", ROOT / "cdb" / "whatoblock-cdb.py")
    assert module.address_to_ask(value) == expected


NOT_LOOKED_UP = [
    "224.0.0.251",
    "ff02::1",
    "64:ff9b::a00:1",
    "::a00:1",
    "4000::1",
    "5f00::1",
    "2002:a00:1::1",
    "2001:db8:4287::1%eth0",
]


def test_addresses_the_api_does_not_look_up_are_not_sent(cdb, api, batch):
    api.post(API, json=batch)
    cdb.add_alerts(*NOT_LOOKED_UP, "203.0.113.96")
    assert cdb.run() == 0
    assert cdb.sent(0) == ["203.0.113.96"]
    state = json.loads(cdb.state.read_text())
    assert state["pending"] == [] and list(state["addresses"]) == ["203.0.113.96"]


def test_scoped_address_pending_from_1_1_1_is_dropped(cdb, api, batch):
    """1.1.1 sent scoped addresses, the API refused them and they stayed pending."""
    cdb.state.write_text(
        json.dumps(
            {"alerts": {}, "addresses": {}, "pending": ["2001:db8:4287::1%eth0"], "refused": {}}
        )
    )
    cdb.alerts.write_text("")
    assert cdb.run() == 0
    assert len(api.calls) == 0
    assert json.loads(cdb.state.read_text())["pending"] == []


def test_embedded_ipv4_is_sent_once_and_listed_as_each_alert_wrote_it(cdb, api, batch):
    api.post(API, json=batch)
    spellings = ["2002:cb00:7160::1", "64:ff9b::cb00:7160", "2001:0:4136:e378:8000:63bf:34ff:8e9f"]
    cdb.add_alerts("203.0.113.96", *spellings)
    cdb.run()
    assert cdb.sent(0) == ["203.0.113.96"]
    listed = cdb.list.read_text()
    assert "203.0.113.96:malicious\n" in listed
    for spelling in spellings:
        assert f'"{spelling}":malicious\n' in listed


def test_second_spelling_answered_in_duplicates_is_not_a_bad_response(cdb):
    """The API answers another spelling of an address already in the batch in duplicates."""
    entry = json.loads((FIXTURES / "api" / "203.0.113.96.json").read_text())
    body = {
        "results": [dict(entry, input="::ffff:203.0.113.96")],
        "errors": [],
        "duplicates": [{"index": 1, "input": "203.0.113.96", "ip": "203.0.113.96"}],
    }
    found = cdb.script.entries_by_address(body)
    assert found["::ffff:203.0.113.96"] is found["203.0.113.96"]
    assert found["203.0.113.96"]["verdict"] == "malicious"


@pytest.mark.parametrize(
    "duplicates",
    [None, "x", [5], [{"input": "a"}], [{"input": "a", "ip": ["x"]}], [{"input": 1, "ip": "b"}]],
)
def test_odd_duplicates_are_ignored(cdb, duplicates):
    assert cdb.script.entries_by_address({"results": [], "duplicates": duplicates}) == {}


NESTED = b"[" * 100000 + b"]" * 100000


def test_deeply_nested_answer_is_held_and_the_state_saved(cdb, api, clock):
    """Counted but unreadable: not sent again with a new key on the next run."""
    api.post(API, body=NESTED, content_type="application/json")
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 2
    state = json.loads(cdb.state.read_text())
    assert state["refused"] == {"203.0.113.96": clock.now}
    assert state["alerts"]["offset"] == cdb.alerts.stat().st_size
    clock.now += 600
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 0
    assert len(api.calls) == 1


def test_deeply_nested_error_answer_is_retried_with_the_same_key(cdb, api, clock):
    for _ in range(3):
        api.post(API, status=503, headers={"Retry-After": "5"}, body=NESTED)
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 2
    assert len({call.request.headers["Idempotency-Key"] for call in api.calls}) == 1
    assert json.loads(cdb.state.read_text())["pending"] == ["203.0.113.96"]


def test_deeply_nested_alert_line_is_skipped(cdb, api, batch):
    api.post(API, json=batch)
    with cdb.alerts.open("ab") as f:
        f.write(b'{"data": ' + NESTED + b"}\n")
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 0
    assert cdb.sent(0) == ["203.0.113.96"]


@pytest.mark.parametrize(
    "body", [{"code": 5}, {"code": ["x"]}, {"code": None, "error": {"a": 1}}, ["x"]]
)
def test_error_code_that_is_not_text_is_named_by_the_status(cdb, api, capsys, body):
    api.post(API, status=400, json=body)
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 2
    assert json.loads(capsys.readouterr().out)["errors"] == ["http_400"]
    assert json.loads(cdb.state.read_text())["pending"] == ["203.0.113.96"]


@pytest.mark.parametrize("value", ["-1", "-3600"])
def test_negative_retry_after_backs_off(cdb, api, clock, value):
    for _ in range(3):
        api.post(API, status=503, headers={"Retry-After": value}, json={"code": "unavailable"})
    cdb.add_alerts("203.0.113.96")
    assert cdb.run() == 2
    assert clock.slept == [30, 30]
    assert json.loads(cdb.state.read_text())["pending"] == ["203.0.113.96"]


@pytest.mark.parametrize("body", [NESTED, b"[]", b'{"data": 5}', b"not json"])
def test_unexpected_server_api_answer_is_a_failed_reload(cdb, api, batch, monkeypatch, body):
    monkeypatch.setenv("WAZUH_API_USER", "user")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "password")
    api.post(API, json=batch)
    api.post(f"{WAZUH_API}/security/user/authenticate", body="token")
    api.put(f"{WAZUH_API}/manager/analysisd/reload", body=body)
    cdb.add_alerts("203.0.113.96")
    assert cdb.run("--reload") == 1
    assert json.loads(cdb.state.read_text())["reload_pending"] is True


def test_another_spelling_within_the_hour_costs_no_lookup(cdb, api, batch, clock):
    """Answers are kept by the address the API answers for, not by the spelling."""
    api.post(API, json=batch)
    cdb.add_alerts("203.0.113.96")
    cdb.run()
    clock.now += 60
    cdb.add_alerts("::ffff:203.0.113.96", "2002:cb00:7160::1")
    assert cdb.run() == 0
    assert len(api.calls) == 1
    assert cdb.list.read_text() == (
        '"2002:cb00:7160::1":malicious\n203.0.113.96:malicious\n"::ffff:203.0.113.96":malicious\n'
    )
    known = json.loads(cdb.state.read_text())["addresses"]
    assert list(known) == ["203.0.113.96"]


def test_state_of_1_1_1_is_keyed_by_the_api_form(cdb, api, batch, clock):
    """1.1.1 kept one entry per spelling: both spellings become one entry, nothing is asked."""
    entry = {"verdict": "malicious", "valid_until": "2027-01-05T02:00:00Z", "checked": clock.now}
    cdb.state.write_text(
        json.dumps(
            {
                "alerts": {},
                "addresses": {
                    "203.0.113.96": dict(entry, checked=clock.now - 100),
                    "::ffff:203.0.113.96": entry,
                    "10.0.0.5": entry,
                },
                "pending": [],
                "refused": {"::ffff:203.0.113.64": clock.now - 60},
            }
        )
    )
    cdb.add_alerts("203.0.113.96", "203.0.113.64")
    assert cdb.run() == 0
    assert len(api.calls) == 0
    state = json.loads(cdb.state.read_text())
    assert state["addresses"] == {
        "203.0.113.96": dict(entry, spellings=["203.0.113.96", "::ffff:203.0.113.96"])
    }
    assert state["refused"] == {"203.0.113.64": clock.now - 60}
    assert cdb.list.read_text() == '203.0.113.96:malicious\n"::ffff:203.0.113.96":malicious\n'
