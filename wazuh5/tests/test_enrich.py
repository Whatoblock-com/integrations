import contextlib
import fcntl
import importlib.util
import json

import pytest
from conftest import (
    API,
    API_ROUTING,
    FIELDS_READ,
    FIXTURES,
    INDEXER,
    ROOT,
    WRONG_VALUES,
    answer_from,
    findings,
    load,
    with_value,
)

FINDINGS = f"{INDEXER}/wazuh-findings-v5-*/_search"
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


@pytest.fixture
def enrich(module, tmp_path, http, monkeypatch):
    monkeypatch.setenv("WAZUH_INDEXER_USERNAME", "whatoblock")
    monkeypatch.setenv("WAZUH_INDEXER_PASSWORD", "secret")
    (tmp_path / "api-key").write_text("test-key\n")

    class Enrich:
        output = tmp_path / "verdicts.ndjson"
        state = tmp_path / "enrich.json"
        addresses = ()

        def findings(self, *addresses):
            """The addresses the findings of the next run hold."""
            self.addresses = addresses

        def search(self, request):
            composite = json.loads(request.body)["aggs"]["addresses"]["composite"]
            # The second page, asked for after the last key of the first, is empty.
            body = findings() if "after" in composite else findings(*self.addresses)
            return 200, {}, json.dumps(body)

        def run(self, *extra):
            return module.main(
                [
                    "enrich",
                    "--output",
                    str(self.output),
                    "--state",
                    str(self.state),
                    "--api-key-file",
                    str(tmp_path / "api-key"),
                    *extra,
                ]
            )

        def lines(self):
            if not self.output.exists():
                return []
            return [json.loads(line)["whatoblock"] for line in self.output.read_text().splitlines()]

        def sent(self, call):
            return json.loads(http.calls[call].request.body)

    enrich = Enrich()
    http.add_callback("POST", FINDINGS, callback=enrich.search)
    return enrich


def test_writes_one_line_per_lookup(enrich, http, batch):
    enrich.findings(*ADDRESSES, "10.0.0.5")
    http.add_callback("POST", API, callback=answer_from(batch))
    assert enrich.run() == 0
    assert enrich.sent(2) == {"ips": ADDRESSES}
    assert http.calls[2].request.headers["X-API-Key"] == "test-key"
    assert http.calls[2].request.headers["User-Agent"] == "whatoblock-wazuh5/1.1.2"
    lines = {line["ip"]: line for line in enrich.lines()}
    assert {ip: line["verdict"] for ip, line in lines.items()} == {
        "203.0.113.96": "malicious",
        "203.0.113.224": "malicious",
        "203.0.113.64": "suspicious",
        "203.0.113.165": "suspicious",
        "2001:db8:4287::1": "suspicious",
        "198.51.100.11": "known_service",
        "198.51.100.134": "not_seen",
    }
    assert lines["203.0.113.96"] == {
        "message": "203.0.113.96 is malicious until 2027-01-05T02:00:00Z: "
        "c2_server, malicious_behaviour, scanning",
        "lookup": "ok",
        "ip": "203.0.113.96",
        "verdict": "malicious",
        "score": 88,
        "reasons": ["c2_server", "malicious_behaviour", "scanning"],
        "earlier_reasons": [],
        "valid_until": "2027-01-05T02:00:00Z",
        "expired": False,
        "first_seen": "2026-12-06T00:00:00Z",
        "last_seen": "2026-12-07T03:00:00Z",
        "shared_exit": False,
        "country": "CN",
        "asn": 64496,
        "as_name": "Example ISP A",
        "usage": "isp",
        "tags": ["busybox_dropper", "family_mozi", "login_bruteforce", "telnet_login_attempt"],
        "evidence_url": "https://whatoblock.com/tcp-udp-scanner/ip?q=203.0.113.96",
    }
    assert lines["198.51.100.11"]["message"].startswith("198.51.100.11 is known service: ")
    assert lines["198.51.100.134"]["message"] == "198.51.100.134 was not seen"


def test_line_starts_with_the_key_the_decoder_checks(enrich, http, batch):
    enrich.findings("203.0.113.96")
    http.add_callback("POST", API, callback=answer_from(batch))
    enrich.run()
    assert enrich.output.read_text().startswith('{"whatoblock":{')


def test_findings_are_read_since_the_last_run_with_an_overlap(enrich, http, batch, clock):
    enrich.findings("203.0.113.96")
    http.add_callback("POST", API, callback=answer_from(batch))
    enrich.run()
    clock.now += 60
    enrich.findings()
    enrich.run()
    query = enrich.sent(3)["query"]["bool"]["filter"]
    assert query[0] == {
        "range": {"@timestamp": {"gte": "2026-12-17T10:50:00Z", "lte": "2026-12-17T11:01:00Z"}}
    }
    assert query[1] == {"terms": {"wazuh.rule.level": ["low", "medium", "high", "critical"]}}


def test_aggregation_pages_are_followed(enrich, http, batch):
    enrich.findings("203.0.113.96")
    http.add_callback("POST", API, callback=answer_from(batch))
    enrich.run("--field", "source.ip", "--min-level", "high")
    page2 = enrich.sent(1)
    assert page2["aggs"]["addresses"]["composite"]["after"] == {"address": "203.0.113.96"}
    assert page2["query"]["bool"]["filter"][1]["terms"]["wazuh.rule.level"] == ["high", "critical"]


def test_an_address_is_looked_up_again_only_after_an_hour(enrich, http, batch, clock):
    http.add_callback("POST", API, callback=answer_from(batch))
    enrich.findings("203.0.113.96")
    enrich.run()
    clock.now += 1800
    enrich.findings("203.0.113.96")
    enrich.run()
    assert len(enrich.lines()) == 1
    clock.now += 1801
    enrich.findings("203.0.113.96")
    enrich.run()
    assert [line["ip"] for line in enrich.lines()] == ["203.0.113.96", "203.0.113.96"]


def test_a_failed_lookup_is_written_once_and_tried_again(enrich, http, batch, clock):
    enrich.findings("203.0.113.96", "198.51.100.11")
    http.post(
        API,
        status=401,
        json={"error": "unauthorized", "code": "unauthorized", "message": "Invalid API key."},
    )
    assert enrich.run() == 2
    assert enrich.lines() == [
        {
            "message": "203.0.113.96 was not checked: unauthorized",
            "lookup": "failed",
            "ip": "203.0.113.96",
            "error": "unauthorized",
        },
        {
            "message": "198.51.100.11 was not checked: unauthorized",
            "lookup": "failed",
            "ip": "198.51.100.11",
            "error": "unauthorized",
        },
    ]
    clock.now += 60
    enrich.findings()
    http.post(API, status=503, json={"error": "unavailable", "code": "unavailable", "message": ""})
    assert enrich.run() == 2
    assert len(enrich.lines()) == 2
    clock.now += 60
    enrich.findings()
    http.add_callback("POST", API, callback=answer_from(batch))
    assert enrich.run() == 0
    assert [line["verdict"] for line in enrich.lines()[2:]] == ["malicious", "known_service"]


def test_quota_exhausted_stops_lookups_until_the_reset(enrich, http, batch, clock):
    enrich.findings("203.0.113.96")
    http.post(
        API,
        status=429,
        headers={"Retry-After": "3600"},
        json={"error": "quota_exhausted", "code": "quota_exhausted", "message": "Used up."},
    )
    assert enrich.run() == 2
    assert clock.slept == []
    clock.now += 600
    enrich.findings("203.0.113.64")
    assert enrich.run() == 2
    assert len(http.calls) == 5
    assert [line["error"] for line in enrich.lines()] == ["quota_exhausted", "quota_exhausted"]
    clock.now += 3000
    enrich.findings()
    http.add_callback("POST", API, callback=answer_from(batch))
    assert enrich.run() == 0
    assert enrich.sent(6) == {"ips": ["203.0.113.96", "203.0.113.64"]}


def test_entries_refused_partway_are_not_checked(enrich, http):
    enrich.findings(
        "203.0.113.96", "203.0.113.64", "203.0.113.165", "198.51.100.11", "198.51.100.88"
    )
    http.post(API, json=load("api/batch-quota-partway.json"))
    assert enrich.run("--batch-size", "4") == 2
    assert len(http.calls) == 3
    lines = enrich.lines()
    assert [(line["ip"], line.get("verdict") or line["error"]) for line in lines] == [
        ("203.0.113.96", "malicious"),
        ("203.0.113.64", "suspicious"),
        ("203.0.113.165", "quota_exhausted"),
        ("198.51.100.11", "quota_exhausted"),
        ("198.51.100.88", "quota_exhausted"),
    ]


def test_rate_limited_batch_is_retried_with_the_same_idempotency_key(enrich, http, batch, clock):
    enrich.findings("203.0.113.96")
    http.post(
        API,
        status=429,
        headers={"Retry-After": "2"},
        json={"error": "rate_limited", "code": "rate_limited", "message": "Slow down."},
    )
    http.add_callback("POST", API, callback=answer_from(batch))
    assert enrich.run() == 0
    assert clock.slept == [2]
    keys = [http.calls[call].request.headers["Idempotency-Key"] for call in (2, 3)]
    assert keys[0] == keys[1]


def test_a_long_retry_after_is_not_waited_out(enrich, http, clock):
    enrich.findings("203.0.113.96")
    http.post(
        API,
        status=429,
        headers={"Retry-After": "120"},
        json={"error": "rate_limited", "code": "rate_limited", "message": "Slow down."},
    )
    assert enrich.run() == 2
    assert clock.slept == []
    assert enrich.lines()[0]["error"] == "rate_limited"


def test_suspicious_answer_past_its_valid_until_is_marked_expired(module, batch, clock):
    answer = next(entry for entry in batch["results"] if entry["ip"] == "203.0.113.165")
    line = module.summarise(answer, clock.now)["whatoblock"]
    assert line["valid_until"] == "2026-12-15T01:00:00Z"
    assert line["expired"] is True


def test_indexer_failure_changes_nothing(enrich, http):
    http.replace(
        "POST", FINDINGS, status=403, json={"error": {"type": "security_exception"}, "status": 403}
    )
    assert enrich.run() == 1
    assert not enrich.state.exists()
    assert not enrich.output.exists()


def test_batches_are_paced(enrich, http, batch, clock):
    """The API takes about one request a second: batches are never sent back to back."""
    enrich.findings(*PACING_ADDRESSES)
    template = next(entry for entry in batch["results"] if entry["verdict"] == "not_seen")

    def answer(request):
        sent = json.loads(request.body)["ips"]
        return 200, {}, json.dumps({"results": [dict(template, ip=ip) for ip in sent]})

    http.add_callback("POST", API, callback=answer)
    assert enrich.run("--batch-size", "50") == 0
    assert len([call for call in http.calls if call.request.url == API]) == 3
    assert len(clock.slept) == 2
    assert all(1 < seconds <= 1.1 for seconds in clock.slept)


@pytest.mark.parametrize(
    ("status", "body", "error", "attempts"),
    [
        (200, '{"results": [', "bad_response", 1),
        (200, "[]", "bad_response", 1),
        (200, '{"results": [{"verdict": "malicious"}]}', "bad_response", 1),
        (500, "Internal Server Error", "http_500", 1),
        (502, "<html>Bad Gateway</html>", "http_502", 3),
        (401, '{"error": "unauthorized"}', "unauthorized", 1),
    ],
)
def test_unexpected_answers_are_not_checked(enrich, http, status, body, error, attempts):
    enrich.findings("203.0.113.96")
    for _ in range(attempts):
        http.post(API, status=status, body=body, content_type="application/json")
    assert enrich.run() == 2
    assert len([call for call in http.calls if call.request.url == API]) == attempts
    assert enrich.lines() == [
        {
            "message": f"203.0.113.96 was not checked: {error}",
            "lookup": "failed",
            "ip": "203.0.113.96",
            "error": error,
        }
    ]


def test_api_url_option(enrich, http, batch):
    enrich.findings("203.0.113.96")
    http.add_callback("POST", "http://127.0.0.1:8080/v1/ip", callback=answer_from(batch))
    assert enrich.run("--api-url", "http://127.0.0.1:8080/") == 0
    assert enrich.lines()[0]["verdict"] == "malicious"


def test_redirect_is_not_followed_and_the_key_stays_with_the_api(enrich, http):
    """requests drops Authorization on a redirect to another host, but not X-API-Key."""
    enrich.findings("203.0.113.96")
    http.post(API, status=301, headers={"Location": "https://other.example/v1/ip"})
    assert enrich.run() == 2
    assert [call.request.url for call in http.calls if "9200" not in call.request.url] == [API]
    assert enrich.lines()[0]["error"] == "http_301"


def test_oversized_answer_is_not_checked(enrich, http, batch, module, monkeypatch):
    monkeypatch.setattr(module, "MAX_BYTES_PER_ADDRESS", 100)
    enrich.findings("203.0.113.96")
    http.add_callback("POST", API, callback=answer_from(batch))
    assert enrich.run() == 2
    assert enrich.lines()[0]["error"] == "bad_response"


def test_plain_http_api_url_is_refused(enrich, http):
    http.assert_all_requests_are_fired = False
    with pytest.raises(SystemExit) as stop:
        enrich.run("--api-url", "http://api.whatoblock.com")
    assert stop.value.code == 2
    assert len(http.calls) == 0


def test_bad_gateway_without_retry_after_backs_off(enrich, http, batch, clock):
    enrich.findings("203.0.113.96")
    http.post(API, status=502, body="<html>Bad Gateway</html>")
    http.post(API, status=504, body="")
    http.add_callback("POST", API, callback=answer_from(batch))
    assert enrich.run() == 0
    assert 30 in clock.slept and clock.slept.count(30) == 2


@pytest.mark.parametrize(
    "change",
    [
        {"valid_until": "garbage"},
        {"valid_until": 1797000000},
        {"reasons": None},
        {"reasons": "c2_server"},
        {"reasons": [1, 2]},
        {"score": "x"},
        {"score": True},
        {"verdict": "weird"},
        {"ip": None, "input": None},
    ],
)
def test_malformed_entry_is_not_checked_and_not_asked_again_within_the_hour(
    enrich, http, batch, clock, capsys, change
):
    """One entry the API would not send: only that address is not checked, the others are
    answered, the state is saved, and the counted lookup is not repeated every run."""
    bad = next(entry for entry in batch["results"] if entry["ip"] == "203.0.113.96")
    bad.update(change)
    if "ip" in change:
        del bad["ip"]
    enrich.findings("203.0.113.96", "198.51.100.11")
    http.add_callback("POST", API, callback=lambda request: (200, {}, json.dumps(batch)))
    assert enrich.run() == 2
    assert "Traceback" not in capsys.readouterr().err
    lines = {line["ip"]: line for line in enrich.lines()}
    assert lines["203.0.113.96"]["error"] == "bad_response"
    assert lines["198.51.100.11"]["verdict"] == "known_service"
    state = json.loads(enrich.state.read_text())
    assert "203.0.113.96" in state["refused"] and "203.0.113.96" not in state["pending"]
    api_calls = [call for call in http.calls if call.request.url == API]
    assert len(api_calls) == 1

    clock.now += 60
    assert enrich.run() == 0
    assert len([call for call in http.calls if call.request.url == API]) == 1
    assert len(enrich.lines()) == 2

    clock.now += 3600
    enrich.run()
    api_calls = [call for call in http.calls if call.request.url == API]
    assert len(api_calls) == 2
    assert "203.0.113.96" in json.loads(api_calls[1].request.body)["ips"]


def test_entry_missing_from_results_is_not_checked(enrich, http, batch):
    enrich.findings("203.0.113.96", "198.51.100.11")
    batch["results"] = [entry for entry in batch["results"] if entry["ip"] == "198.51.100.11"]
    http.add_callback("POST", API, callback=lambda request: (200, {}, json.dumps(batch)))
    assert enrich.run() == 2
    assert {line["ip"]: line.get("error") for line in enrich.lines()} == {
        "203.0.113.96": "bad_response",
        "198.51.100.11": None,
    }


def test_entry_without_score_or_valid_until_is_used(enrich, http, batch):
    entry = next(entry for entry in batch["results"] if entry["ip"] == "198.51.100.11")
    del entry["score"]
    del entry["valid_until"]
    enrich.findings("198.51.100.11")
    http.add_callback("POST", API, callback=answer_from(batch))
    assert enrich.run() == 0
    (line,) = enrich.lines()
    assert line["verdict"] == "known_service" and line["score"] is None


def test_old_state_without_refused_is_read(enrich, http, batch):
    enrich.state.write_text(
        json.dumps({"until": None, "addresses": {}, "pending": {}, "quota_until": 0})
    )
    enrich.findings("203.0.113.96")
    http.add_callback("POST", API, callback=answer_from(batch))
    assert enrich.run() == 0
    assert json.loads(enrich.state.read_text())["refused"] == {}


def test_a_second_run_at_the_same_time_stops(enrich, http, capsys):
    http.assert_all_requests_are_fired = False
    enrich.findings("203.0.113.96")
    with open(f"{enrich.state}.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert enrich.run() == 3
    assert len(http.calls) == 0
    assert "in progress" in capsys.readouterr().err
    assert not enrich.state.exists()


def test_batch_too_large_is_split_down_to_single_addresses(enrich, http, batch):
    """413: halves are sent with new Idempotency-Keys; one address still refused alone is not
    checked as batch_too_large, the others are answered."""
    entries = {entry["ip"]: entry for entry in batch["results"]}
    too_large = {"error": "batch_too_large", "code": "batch_too_large", "message": ""}

    def callback(request):
        sent = json.loads(request.body)["ips"]
        if len(sent) > 1 and "203.0.113.96" in sent or sent == ["203.0.113.96"]:
            return 413, {}, json.dumps(too_large)
        return 200, {}, json.dumps(dict(batch, results=[entries[ip] for ip in sent]))

    enrich.findings("203.0.113.96", "203.0.113.224", "203.0.113.64", "198.51.100.11")
    http.add_callback("POST", API, callback=callback)
    assert enrich.run() == 2
    api_calls = [call for call in http.calls if call.request.url == API]
    sizes = [len(json.loads(call.request.body)["ips"]) for call in api_calls]
    assert sizes == [4, 2, 1, 1, 2]
    keys = [call.request.headers["Idempotency-Key"] for call in api_calls]
    assert len(set(keys)) == len(keys)
    lines = {line["ip"]: line for line in enrich.lines()}
    assert lines["203.0.113.96"]["error"] == "batch_too_large"
    assert {lines[ip]["verdict"] for ip in ("203.0.113.224", "203.0.113.64", "198.51.100.11")}


def _api_calls(http):
    return [call for call in http.calls if call.request.url == API]


@pytest.mark.parametrize("value", WRONG_VALUES, ids=repr)
@pytest.mark.parametrize("path", FIELDS_READ)
def test_wrong_type_in_any_field_read_is_not_asked_again_within_the_hour(
    enrich, http, batch, clock, capsys, path, value
):
    entry = [e for e in batch["results"] if e["ip"] == "203.0.113.96"][0]
    http.post(API, json=dict(batch, results=[with_value(entry, path, value)]))
    enrich.findings("203.0.113.96")
    assert enrich.run() in (0, 2)
    assert "Traceback" not in capsys.readouterr().err
    clock.now += 60
    enrich.findings("203.0.113.96")
    assert enrich.run() == 0
    assert len(_api_calls(http)) == 1


@pytest.mark.parametrize("verdict", ["malicious", "suspicious"])
def test_listed_verdict_without_valid_until_is_not_checked(enrich, http, batch, verdict):
    entry = [e for e in batch["results"] if e["ip"] == "203.0.113.96"][0]
    http.post(API, json=dict(batch, results=[dict(entry, verdict=verdict, valid_until=None)]))
    enrich.findings("203.0.113.96")
    assert enrich.run() == 2
    assert enrich.lines()[0]["error"] == "bad_response"


@pytest.mark.parametrize(("value", "expected"), API_ROUTING)
def test_addresses_are_judged_as_the_api_judges_them(value, expected):
    """Without the test stand ins: the address the API would look up, or None."""
    spec = importlib.util.spec_from_file_location(
        "whatoblock_routing", ROOT / "whatoblock-wazuh5.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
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


def test_addresses_the_api_does_not_look_up_are_not_sent(enrich, http, batch):
    enrich.findings(*NOT_LOOKED_UP, "203.0.113.96")
    http.add_callback("POST", API, callback=answer_from(batch))
    assert enrich.run() == 0
    assert enrich.sent(2) == {"ips": ["203.0.113.96"]}
    assert [line["ip"] for line in enrich.lines()] == ["203.0.113.96"]


@pytest.mark.parametrize(
    "spellings",
    [
        ["::ffff:203.0.113.96"],
        ["2002:cb00:7160::1", "64:ff9b::cb00:7160", "2001:0:4136:e378:8000:63bf:34ff:8e9f"],
    ],
)
def test_spellings_of_one_address_are_sent_once(enrich, http, batch, clock, spellings, capsys):
    """Before, the second spelling was answered in duplicates only and came out bad_response."""
    enrich.findings("203.0.113.96", *spellings)
    http.add_callback("POST", API, callback=answer_from(batch))
    assert enrich.run() == 0
    assert enrich.sent(2) == {"ips": ["203.0.113.96"]}
    summary = json.loads(capsys.readouterr().out)
    assert summary["not_checked"] == 0 and summary["errors"] == []
    (line,) = enrich.lines()
    assert line["ip"] == "203.0.113.96" and line["verdict"] == "malicious"
    state = json.loads(enrich.state.read_text())
    assert list(state["addresses"]) == ["203.0.113.96"]
    assert state["addresses"]["203.0.113.96"]["spellings"] == sorted({"203.0.113.96", *spellings})
    assert state["refused"] == {}


def test_second_spelling_answered_in_duplicates_is_not_a_bad_response(module, batch):
    entry = next(entry for entry in batch["results"] if entry["ip"] == "203.0.113.96")
    body = {
        "results": [dict(entry, input="::ffff:203.0.113.96")],
        "errors": [],
        "duplicates": [{"index": 1, "input": "203.0.113.96", "ip": "203.0.113.96"}],
    }
    found = module.entries_by_address(body)
    assert found["::ffff:203.0.113.96"] is found["203.0.113.96"]
    assert found["203.0.113.96"]["verdict"] == "malicious"


NESTED = b"[" * 100000 + b"]" * 100000


def test_deeply_nested_answer_is_held_and_the_state_saved(enrich, http, clock, capsys):
    """Counted but unreadable: not sent again with a new key on the next run."""
    enrich.findings("203.0.113.96")
    http.post(API, body=NESTED, content_type="application/json")
    assert enrich.run() == 2
    assert "Traceback" not in capsys.readouterr().err
    state = json.loads(enrich.state.read_text())
    assert state["until"] == clock.now and "203.0.113.96" in state["refused"]
    assert enrich.lines()[0]["error"] == "bad_response"
    clock.now += 60
    assert enrich.run() == 0
    assert len(_api_calls(http)) == 1


def test_deeply_nested_error_answer_is_retried_with_the_same_key(enrich, http, clock):
    enrich.findings("203.0.113.96")
    for _ in range(3):
        http.post(API, status=503, headers={"Retry-After": "5"}, body=NESTED)
    assert enrich.run() == 2
    assert len({call.request.headers["Idempotency-Key"] for call in _api_calls(http)}) == 1
    assert enrich.lines()[0]["error"] == "http_503"
    assert "203.0.113.96" in json.loads(enrich.state.read_text())["pending"]


@pytest.mark.parametrize(
    "body", [{"code": 5}, {"code": ["x"]}, {"code": None, "error": {"a": 1}}, ["x"]]
)
def test_error_code_that_is_not_text_is_named_by_the_status(enrich, http, capsys, body):
    enrich.findings("203.0.113.96")
    http.post(API, status=400, json=body)
    assert enrich.run() == 2
    assert json.loads(capsys.readouterr().out)["errors"] == ["http_400"]
    assert enrich.lines()[0]["error"] == "http_400"


@pytest.mark.parametrize("value", ["-1", "-3600"])
def test_negative_retry_after_backs_off(enrich, http, clock, value):
    enrich.findings("203.0.113.96")
    for _ in range(3):
        http.post(API, status=503, headers={"Retry-After": value}, json={"code": "unavailable"})
    assert enrich.run() == 2
    assert clock.slept == [30, 30]
    assert json.loads(enrich.state.read_text())["quota_until"] == 0


def test_negative_retry_after_on_quota_exhausted_sets_no_reset(enrich, http, clock):
    enrich.findings("203.0.113.96")
    http.post(API, status=429, headers={"Retry-After": "-5"}, json={"code": "quota_exhausted"})
    assert enrich.run() == 2
    assert json.loads(enrich.state.read_text())["quota_until"] == 0


@pytest.mark.parametrize("body", [b"[" * 100000, b"not json"])
def test_indexer_answer_that_is_not_json_is_an_indexer_error(module, http, body):
    http.get(f"{INDEXER}/x", body=body)
    indexer = module.Indexer(INDEXER, ("user", "password"), True)
    with pytest.raises(module.IndexerError):
        indexer.request("GET", "/x")


def test_indexer_answer_nested_too_deep_to_read_is_an_indexer_error(module, http, monkeypatch):
    real_loads = json.loads

    def loads(text, *args, **kwargs):
        if text == '["too deep"]':
            raise RecursionError
        return real_loads(text, *args, **kwargs)

    monkeypatch.setattr(json, "loads", loads)
    http.get(f"{INDEXER}/x", body=b'["too deep"]')
    indexer = module.Indexer(INDEXER, ("user", "password"), True)
    with pytest.raises(module.IndexerError):
        indexer.request("GET", "/x")


def test_deeply_nested_indexer_answer_is_read_or_an_indexer_error(module, http):
    # Python 3.14 and later read this depth, older versions stop with RecursionError.
    http.get(f"{INDEXER}/x", body=NESTED)
    indexer = module.Indexer(INDEXER, ("user", "password"), True)
    with contextlib.suppress(module.IndexerError):
        assert isinstance(indexer.request("GET", "/x"), list)


def test_sample_hashes_in_the_fixtures_are_placeholders():
    """The recorded answers named real samples: the fixtures keep placeholder hashes only."""
    samples = []
    for path in sorted((FIXTURES / "api").glob("*.json")):
        body = json.loads(path.read_text())
        for entry in body.get("results", [body]):
            samples += ((entry.get("c2") or {}).get("samples")) or []
    assert samples
    for sample in samples:
        for key in ("sha256", "md5", "sha1"):
            assert len(set(sample[key])) == 1, (key, sample[key])


def test_another_spelling_within_the_hour_costs_no_lookup(enrich, http, batch, clock):
    """Answers are kept by the address the API answers for, not by the spelling."""
    http.add_callback("POST", API, callback=answer_from(batch))
    enrich.findings("203.0.113.96")
    enrich.run()
    clock.now += 60
    enrich.findings("::ffff:203.0.113.96", "2002:cb00:7160::1")
    assert enrich.run() == 0
    assert len(_api_calls(http)) == 1
    known = json.loads(enrich.state.read_text())["addresses"]
    assert known["203.0.113.96"]["spellings"] == [
        "2002:cb00:7160::1",
        "203.0.113.96",
        "::ffff:203.0.113.96",
    ]
    assert list(known) == ["203.0.113.96"]


def test_state_of_1_1_1_is_keyed_by_the_api_form(enrich, http, clock):
    entry = {"verdict": "malicious", "valid_until": "2027-01-05T02:00:00Z", "checked": clock.now}
    enrich.state.write_text(
        json.dumps(
            {
                "until": clock.now - 60,
                "addresses": {"203.0.113.96": entry, "::ffff:203.0.113.96": entry},
                "pending": {},
                "quota_until": 0,
                "refused": {"::ffff:203.0.113.64": clock.now - 60},
            }
        )
    )
    enrich.findings("::ffff:203.0.113.96", "203.0.113.64")
    assert enrich.run() == 0
    assert len(_api_calls(http)) == 0
    state = json.loads(enrich.state.read_text())
    assert state["addresses"] == {
        "203.0.113.96": dict(entry, spellings=["203.0.113.96", "::ffff:203.0.113.96"])
    }
    assert state["refused"] == {"203.0.113.64": clock.now - 60}


def test_list_rules_hold_every_spelling(module, clock):
    known = {
        "203.0.113.96": {
            "verdict": "malicious",
            "valid_until": "2027-01-05T02:00:00Z",
            "checked": clock.now,
            "spellings": ["203.0.113.96", "::ffff:203.0.113.96"],
        }
    }
    (rule,) = module.list_rules(known, clock.now).values()
    assert rule["detection"]["selection"]["source.ip"] == ["203.0.113.96", "::ffff:203.0.113.96"]
