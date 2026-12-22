import json

import pytest
from conftest import API, INDEXER, answer_from, findings, load

FINDINGS = f"{INDEXER}/wazuh-findings-v5-*/_search"
ADDRESSES = [
    "222.140.182.96",
    "180.232.224.10",
    "23.191.200.64",
    "136.158.30.165",
    "2605:a140:2087:4287::1",
    "1.1.1.1",
    "178.129.134.55",
]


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
    assert http.calls[2].request.headers["User-Agent"] == "whatoblock-wazuh5/1.1.0"
    lines = {line["ip"]: line for line in enrich.lines()}
    assert {ip: line["verdict"] for ip, line in lines.items()} == {
        "222.140.182.96": "malicious",
        "180.232.224.10": "malicious",
        "23.191.200.64": "suspicious",
        "136.158.30.165": "suspicious",
        "2605:a140:2087:4287::1": "suspicious",
        "1.1.1.1": "known_service",
        "178.129.134.55": "not_seen",
    }
    assert lines["222.140.182.96"] == {
        "message": "222.140.182.96 is malicious until 2027-01-05T02:00:00Z: "
        "c2_server, malicious_behaviour, scanning",
        "lookup": "ok",
        "ip": "222.140.182.96",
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
        "asn": 4837,
        "as_name": "CHINA UNICOM China169 Backbone",
        "usage": "isp",
        "tags": ["busybox_dropper", "family_mozi", "login_bruteforce", "telnet_login_attempt"],
        "evidence_url": "https://whatoblock.com/tcp-udp-scanner/ip?q=222.140.182.96",
    }
    assert lines["1.1.1.1"]["message"].startswith("1.1.1.1 is known service: ")
    assert lines["178.129.134.55"]["message"] == "178.129.134.55 was not seen"


def test_line_starts_with_the_key_the_decoder_checks(enrich, http, batch):
    enrich.findings("222.140.182.96")
    http.add_callback("POST", API, callback=answer_from(batch))
    enrich.run()
    assert enrich.output.read_text().startswith('{"whatoblock":{')


def test_findings_are_read_since_the_last_run_with_an_overlap(enrich, http, batch, clock):
    enrich.findings("222.140.182.96")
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
    enrich.findings("222.140.182.96")
    http.add_callback("POST", API, callback=answer_from(batch))
    enrich.run("--field", "source.ip", "--min-level", "high")
    page2 = enrich.sent(1)
    assert page2["aggs"]["addresses"]["composite"]["after"] == {"address": "222.140.182.96"}
    assert page2["query"]["bool"]["filter"][1]["terms"]["wazuh.rule.level"] == ["high", "critical"]


def test_an_address_is_looked_up_again_only_after_an_hour(enrich, http, batch, clock):
    http.add_callback("POST", API, callback=answer_from(batch))
    enrich.findings("222.140.182.96")
    enrich.run()
    clock.now += 1800
    enrich.findings("222.140.182.96")
    enrich.run()
    assert len(enrich.lines()) == 1
    clock.now += 1801
    enrich.findings("222.140.182.96")
    enrich.run()
    assert [line["ip"] for line in enrich.lines()] == ["222.140.182.96", "222.140.182.96"]


def test_a_failed_lookup_is_written_once_and_tried_again(enrich, http, batch, clock):
    enrich.findings("222.140.182.96", "1.1.1.1")
    http.post(
        API,
        status=401,
        json={"error": "unauthorized", "code": "unauthorized", "message": "Invalid API key."},
    )
    assert enrich.run() == 2
    assert enrich.lines() == [
        {
            "message": "222.140.182.96 was not checked: unauthorized",
            "lookup": "failed",
            "ip": "222.140.182.96",
            "error": "unauthorized",
        },
        {
            "message": "1.1.1.1 was not checked: unauthorized",
            "lookup": "failed",
            "ip": "1.1.1.1",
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
    enrich.findings("222.140.182.96")
    http.post(
        API,
        status=429,
        headers={"Retry-After": "3600"},
        json={"error": "quota_exhausted", "code": "quota_exhausted", "message": "Used up."},
    )
    assert enrich.run() == 2
    assert clock.slept == []
    clock.now += 600
    enrich.findings("23.191.200.64")
    assert enrich.run() == 2
    assert len(http.calls) == 5
    assert [line["error"] for line in enrich.lines()] == ["quota_exhausted", "quota_exhausted"]
    clock.now += 3000
    enrich.findings()
    http.add_callback("POST", API, callback=answer_from(batch))
    assert enrich.run() == 0
    assert enrich.sent(6) == {"ips": ["222.140.182.96", "23.191.200.64"]}


def test_entries_refused_partway_are_not_checked(enrich, http):
    enrich.findings("222.140.182.96", "23.191.200.64", "136.158.30.165", "1.1.1.1", "8.8.8.8")
    http.post(API, json=load("api/batch-quota-partway.json"))
    assert enrich.run("--batch-size", "4") == 2
    assert len(http.calls) == 3
    lines = enrich.lines()
    assert [(line["ip"], line.get("verdict") or line["error"]) for line in lines] == [
        ("222.140.182.96", "malicious"),
        ("23.191.200.64", "suspicious"),
        ("136.158.30.165", "quota_exhausted"),
        ("1.1.1.1", "quota_exhausted"),
        ("8.8.8.8", "quota_exhausted"),
    ]


def test_rate_limited_batch_is_retried_with_the_same_idempotency_key(enrich, http, batch, clock):
    enrich.findings("222.140.182.96")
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
    enrich.findings("222.140.182.96")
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
    answer = next(entry for entry in batch["results"] if entry["ip"] == "136.158.30.165")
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
    enrich.findings(*[f"222.140.{i // 200}.{i % 200}" for i in range(120)])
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
    enrich.findings("222.140.182.96")
    for _ in range(attempts):
        http.post(API, status=status, body=body, content_type="application/json")
    assert enrich.run() == 2
    assert len([call for call in http.calls if call.request.url == API]) == attempts
    assert enrich.lines() == [
        {
            "message": f"222.140.182.96 was not checked: {error}",
            "lookup": "failed",
            "ip": "222.140.182.96",
            "error": error,
        }
    ]


def test_api_url_option(enrich, http, batch):
    enrich.findings("222.140.182.96")
    http.add_callback("POST", "http://127.0.0.1:8080/v1/ip", callback=answer_from(batch))
    assert enrich.run("--api-url", "http://127.0.0.1:8080/") == 0
    assert enrich.lines()[0]["verdict"] == "malicious"
