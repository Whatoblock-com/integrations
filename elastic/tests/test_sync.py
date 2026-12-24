import ipaddress
import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import elasticsearch
import pytest

from whatoblock_elastic import addresses as waddresses
from whatoblock_elastic import sync as wsync
from whatoblock_elastic.api import Client, Lookup

# The fixtures were recorded on 17 December 2026 around 10:35 UTC.
NOW = datetime(2026, 12, 17, 11, 0, tzinfo=timezone.utc)


class FakeIndices:
    def __init__(self):
        self.created = {}

    def exists(self, index):
        return index in self.created

    def create(self, index, mappings):
        self.created[index] = mappings


class FakeElasticsearch:
    def __init__(self, buckets=None, missing=(), refuse=(), fail_bulk=False):
        self.indices = FakeIndices()
        self.buckets = buckets or {}
        self.missing = set(missing)
        self.refuse = set(refuse)
        self.fail_bulk = fail_bulk
        self.operations = []
        self.bulks = []
        self.searches = []
        self.deleted_by_query = []

    def search(self, **kwargs):
        self.searches.append(kwargs)
        aggregations = {
            name: {"addresses": {"buckets": self.buckets.get(name, [])}} for name in kwargs["aggs"]
        }
        return {"aggregations": aggregations}

    def bulk(self, operations):
        if self.fail_bulk:
            raise elasticsearch.ConnectionError("connection refused")
        self.bulks.append(operations)
        self.operations.extend(operations)
        items = []
        for op in operations:
            if "index" in op:
                _id = op["index"]["_id"]
                status = 400 if _id in self.refuse else 201
                items.append({"index": {"_id": _id, "status": status}})
            elif "delete" in op:
                _id = op["delete"]["_id"]
                status = 404 if _id in self.missing else 200
                items.append({"delete": {"_id": _id, "status": status}})
        return {"errors": False, "items": items}

    def delete_by_query(self, index, query, conflicts):
        self.deleted_by_query.append(query)
        return {"deleted": 0}

    def actions(self):
        return {
            op[action]["_id"]: action
            for op in self.operations
            for action in ("index", "delete")
            if action in op
        }


class FakeClient:
    """Answers with the given Lookup, or with one Lookup per batch from parts."""

    def __init__(self, answers=None, unchecked=None, parts=None):
        self.parts = parts or [Lookup(answers or {}, unchecked or {})]
        self.asked = None

    def batches(self, addresses):
        self.asked = list(addresses)
        yield from self.parts


@pytest.fixture
def batch(fixture):
    return {answer["ip"]: answer for answer in fixture("batch.json")["results"]}


def test_only_malicious_by_default(batch):
    es = FakeElasticsearch()
    counts, unchecked = wsync.sync(es, FakeClient(batch), list(batch), now=NOW)
    actions = es.actions()
    assert {ip for ip, action in actions.items() if action == "index"} == {
        "198.51.100.10",
        "198.51.100.11",
    }
    # Everything else loses an indicator it may hold from an earlier run.
    assert actions["203.0.113.20"] == "delete"
    assert actions["198.51.100.53"] == "delete"
    assert actions["203.0.113.129"] == "delete"
    assert counts["written"] == 2
    assert counts["malicious"] == 2 and counts["suspicious"] == 3
    assert unchecked == {}


def test_suspicious_only_while_valid_until_lies_ahead(batch):
    es = FakeElasticsearch()
    wsync.sync(es, FakeClient(batch), list(batch), include_suspicious=True, now=NOW)
    actions = es.actions()
    assert actions["203.0.113.20"] == "index"  # valid until 24 December
    assert actions["203.0.113.21"] == "delete"  # valid until 15 December, context now
    assert actions["2001:db8:4287::1"] == "delete"
    assert actions["198.51.100.53"] == "delete"


def test_known_service_and_not_seen_are_never_indicators(batch):
    for answer in batch.values():
        if answer["verdict"] in ("known_service", "not_seen"):
            assert not wsync.is_current(answer, {"malicious", "suspicious"}, NOW)


def test_unchecked_addresses_are_left_alone(fixture):
    results = fixture("batch-quota-partway.json")["results"]
    answers = {entry["ip"]: entry for entry in results if "verdict" in entry}
    unchecked = {entry["ip"]: entry["error"] for entry in results if "error" in entry}
    es = FakeElasticsearch()
    counts, left = wsync.sync(es, FakeClient(answers, unchecked), [], now=NOW)
    assert set(es.actions()) == {"198.51.100.10", "203.0.113.20"}
    assert left == {"203.0.113.21": "quota_exhausted", "198.51.100.53": "quota_exhausted"}


def test_missing_indicator_on_delete_is_not_a_failure(batch):
    es = FakeElasticsearch(missing={"198.51.100.53", "203.0.113.129"})
    counts, _ = wsync.sync(es, FakeClient(batch), list(batch), now=NOW)
    assert counts["failed"] == 0
    assert counts["removed"] == 4


def test_expired_indicators_are_deleted(batch):
    es = FakeElasticsearch()
    wsync.sync(es, FakeClient(batch), list(batch), now=NOW)
    assert es.deleted_by_query == [
        {"range": {"whatoblock.valid_until": {"lte": "2026-12-17T11:00:00+00:00"}}}
    ]


def test_document_is_ecs(batch):
    doc = wsync.to_document(batch["198.51.100.10"], NOW)
    assert doc["event"] == {"kind": "enrichment", "category": ["threat"], "type": ["indicator"]}
    assert doc["threat"]["feed"]["name"] == "whatoblock IP Intelligence"
    indicator = doc["threat"]["indicator"]
    assert indicator["type"] == "ipv4-addr"
    assert indicator["ip"] == "198.51.100.10"
    assert indicator["confidence"] == "High"
    assert indicator["first_seen"] == "2026-12-06T00:00:00Z"
    assert indicator["last_seen"] == "2026-12-07T03:00:00Z"
    assert indicator["modified_at"] == "2026-12-17T10:00:00Z"
    assert indicator["sightings"] == 83
    assert indicator["as"] == {"number": 64496, "organization": {"name": "Example Network A"}}
    assert indicator["geo"] == {"country_iso_code": "CN"}
    assert indicator["reference"] == "https://whatoblock.com/tcp-udp-scanner/ip?q=198.51.100.10"
    assert indicator["description"] == (
        "whatoblock malicious, score 88, valid until 2027-01-05T02:00:00Z: "
        "c2_server, malicious_behaviour, scanning"
    )
    assert doc["whatoblock"]["valid_until"] == "2027-01-05T02:00:00Z"
    assert "family_mozi" in doc["whatoblock"]["tags"]


def test_suspicious_document_carries_earlier_reasons(batch):
    doc = wsync.to_document(batch["203.0.113.20"], NOW)
    assert doc["threat"]["indicator"]["confidence"] == "Medium"
    assert "(earlier: " in doc["threat"]["indicator"]["description"]


def test_ipv6_indicator_type(batch):
    answer = dict(batch["2001:db8:4287::1"], verdict="malicious")
    assert wsync.to_document(answer, NOW)["threat"]["indicator"]["type"] == "ipv6-addr"


def test_odd_optional_fields_are_left_out(batch):
    answer = dict(
        batch["198.51.100.10"],
        first_seen=17,
        last_seen="yesterday",
        as_of=["2026-12-17T10:00:00Z"],
        observations={"scanner": "many", "heartbeat": True, "c2_server": -4, "c2_client": 2},
        country=["CN"],
        asn=[64496],
        evidence_url="http://whatoblock.example.net/",
        shared_exit="no",
        tags=["login_bruteforce", {"name": 7}, {"name": "family_mozi"}],
    )
    doc = wsync.to_document(answer, NOW)
    indicator = doc["threat"]["indicator"]
    for name in ("first_seen", "last_seen", "modified_at", "geo", "as", "reference"):
        assert name not in indicator
    assert indicator["sightings"] == 2
    assert doc["whatoblock"]["shared_exit"] is None
    assert doc["whatoblock"]["tags"] == ["family_mozi"]


def test_sync_never_raises_on_odd_answers(batch):
    good = batch["198.51.100.10"]
    answers = {
        "198.51.100.1": dict(good, ip="198.51.100.1", reasons=[{"x": 1}]),
        "198.51.100.2": dict(good, ip="198.51.100.2", tags=["login_bruteforce"]),
        "198.51.100.3": dict(good, ip="198.51.100.3", valid_until=4102444800),
        "198.51.100.4": dict(good, ip="198.51.100.4", valid_until="soon"),
        "198.51.100.5": dict(good, ip="198.51.100.5", asn=[64500]),
        "198.51.100.6": dict(good, ip="198.51.100.6", valid_until="2027-01-05T02:00:00"),
        "198.51.100.7": dict(good, ip=["198.51.100.7"]),
    }
    es = FakeElasticsearch()
    counts, unchecked = wsync.sync(es, FakeClient(answers), list(answers), now=NOW)
    assert es.actions() == {"198.51.100.2": "index", "198.51.100.5": "index"}
    assert unchecked == {
        address: "bad_response"
        for address in ("198.51.100.1", "198.51.100.3", "198.51.100.4", "198.51.100.6")
    } | {"198.51.100.7": "bad_response"}


def test_each_batch_is_written_when_it_is_answered(batch):
    parts = [
        Lookup({"198.51.100.10": batch["198.51.100.10"]}, {}),
        Lookup({"198.51.100.11": batch["198.51.100.11"]}, {}),
        Lookup({}, {"203.0.113.20": "incomplete_answer", "203.0.113.21": "incomplete_answer"}),
    ]
    es = FakeElasticsearch()
    sent = ["198.51.100.10", "198.51.100.11", "203.0.113.20", "203.0.113.21"]
    counts, unchecked = wsync.sync(es, FakeClient(parts=parts), sent, now=NOW)
    assert [[op for op in ops if "index" in op] for ops in es.bulks] == [
        [{"index": {"_index": "whatoblock-indicators", "_id": "198.51.100.10"}}],
        [{"index": {"_index": "whatoblock-indicators", "_id": "198.51.100.11"}}],
    ]
    assert counts["written"] == 2
    assert unchecked == {"203.0.113.20": "incomplete_answer", "203.0.113.21": "incomplete_answer"}


def test_only_globally_routable_addresses_are_looked_up():
    client = FakeClient()
    sent = [
        "198.51.100.10",
        "::ffff:198.51.100.10",
        "64:ff9b::c633:640a",
        "10.0.0.1",
        "192.0.2.1",
        "239.255.255.250",
        "64:ff9b::a00:1",
        "::a00:1",
        "ff02::1",
        "2001:DB8::1",
        "fe80::1%eth0",
        "not-an-ip",
    ]
    counts, unchecked = wsync.sync(FakeElasticsearch(), client, sent, now=NOW)
    assert client.asked == ["198.51.100.10", "2001:db8::1"]
    assert counts["local"] == 5
    assert unchecked == {"fe80::1%eth0": "invalid_ip", "not-an-ip": "invalid_ip"}


def test_addresses_from_events_most_frequent_public_first():
    es = FakeElasticsearch(
        buckets={
            "f0": [
                {"key": "192.0.2.7", "doc_count": 3},
                {"key": "198.51.100.10", "doc_count": 40},
                {"key": "100.64.1.1", "doc_count": 99},
                {"key": "239.255.255.250", "doc_count": 80},
                {"key": "64:ff9b::a00:1", "doc_count": 70},
            ],
            "f1": [
                {"key": "198.51.100.11", "doc_count": 20},
                {"key": "64:ff9b::c633:640a", "doc_count": 5},
                {"key": "ff02::1", "doc_count": 50},
                {"key": "-", "doc_count": 50},
            ],
        }
    )
    addresses = wsync.addresses_from_events(
        es, "logs-*", ["source.ip", "destination.ip"], "now-1h", 10
    )
    # 192.0.2.7 is a documentation address, 100.64.1.1 shared address space, 239.255.255.250 and
    # ff02::1 multicast, 64:ff9b::a00:1 holds the private 10.0.0.1. 64:ff9b::c633:640a holds
    # 198.51.100.10 and counts for it.
    assert addresses == ["198.51.100.10", "198.51.100.11"]
    search = es.searches[0]
    assert search["size"] == 0
    assert search["query"] == {"range": {"@timestamp": {"gte": "now-1h"}}}
    assert search["aggs"]["f1"]["aggs"]["addresses"]["terms"] == {
        "field": "destination.ip",
        "size": 10,
    }
    excluded = search["aggs"]["f0"]["filter"]["bool"]["must_not"]
    assert {"term": {"source.ip": "10.0.0.0/8"}} in excluded


def test_addresses_from_events_limit():
    es = FakeElasticsearch(
        buckets={"f0": [{"key": f"198.51.100.{i}", "doc_count": 100 - i} for i in range(5)]}
    )
    assert wsync.addresses_from_events(es, "logs-*", ["source.ip"], "now-1h", 2) == [
        "198.51.100.0",
        "198.51.100.1",
    ]


def test_addresses_from_file(tmp_path):
    path = tmp_path / "ips.txt"
    path.write_text(
        "# watch list\n10.0.0.1\n127.0.0.1\n192.168.1.1\n64:ff9b::a00:1\n192.0.2.7\n"
        "198.51.100.10\n\n2001:DB8:4287::1\n::ffff:198.51.100.10\nnot-an-ip\n198.51.100.53\n"
    )
    assert wsync.addresses_from_file(path, 3) == ["198.51.100.10", "2001:db8:4287::1", "not-an-ip"]


@pytest.mark.real_rules
def test_aggregation_filter_holds_only_local_addresses():
    routable = [
        network
        for table in waddresses.RULES.values()
        for network, is_routable in table
        if is_routable
    ]
    for cidr in wsync.NON_GLOBAL:
        network = ipaddress.ip_network(cidr)
        assert waddresses.is_local(str(network[0])) and waddresses.is_local(str(network[-1]))
        inside = [r for r in routable if r.version == network.version and r.subnet_of(network)]
        assert inside == [], cidr


def test_index_created_once():
    es = FakeElasticsearch()
    wsync.ensure_index(es, "whatoblock-indicators")
    wsync.ensure_index(es, "whatoblock-indicators")
    mappings = es.indices.created["whatoblock-indicators"]
    indicator = mappings["properties"]["threat"]["properties"]["indicator"]["properties"]
    assert indicator["ip"] == {"type": "ip"}


def test_main_needs_the_keys(monkeypatch, capsys):
    for name in ("ELASTICSEARCH_URL", "ELASTICSEARCH_API_KEY", "WHATOBLOCK_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(SystemExit) as exit_info:
        wsync.main([])
    assert exit_info.value.code == 2
    assert "WHATOBLOCK_API_KEY" in capsys.readouterr().err


@pytest.mark.parametrize("value", ["0", "-1", "1001", "ten", "2.5"])
def test_batch_size_is_checked(value, capsys):
    with pytest.raises(SystemExit) as exit_info:
        wsync.main(["--batch-size", value])
    assert exit_info.value.code == 2
    assert "must be a whole number from 1 to 1000" in capsys.readouterr().err


@pytest.mark.parametrize("value", ["0", "-5"])
def test_max_addresses_is_checked(value, capsys):
    with pytest.raises(SystemExit):
        wsync.main(["--max-addresses", value])
    assert "must be a whole number of at least 1" in capsys.readouterr().err


@pytest.fixture
def run(monkeypatch, tmp_path):
    """main() over a file of addresses with a fake cluster and API."""
    for name in ("ELASTICSEARCH_URL", "ELASTICSEARCH_API_KEY", "WHATOBLOCK_API_KEY"):
        monkeypatch.setenv(name, "x")
    path = tmp_path / "ips.txt"

    def start(es, client, lines=("198.51.100.10",)):
        path.write_text("\n".join(lines) + "\n")
        monkeypatch.setattr(wsync, "Elasticsearch", lambda *args, **kwargs: es)
        monkeypatch.setattr(wsync, "Client", lambda *args, **kwargs: client)
        return wsync.main(["--file", str(path), "--state-dir", str(tmp_path / "state")])

    return start


def test_exit_0_when_every_address_was_checked(run, batch):
    assert run(FakeElasticsearch(), FakeClient({"198.51.100.10": batch["198.51.100.10"]})) == 0


def test_exit_0_when_only_local_addresses_were_skipped(run, batch):
    client = FakeClient({"198.51.100.10": batch["198.51.100.10"]})
    assert run(FakeElasticsearch(), client, ["198.51.100.10", "10.0.0.1", "ff02::1"]) == 0
    assert client.asked == ["198.51.100.10"]


def test_exit_2_when_some_were_not_checked(run, batch):
    client = FakeClient({}, {"198.51.100.10": "quota_exhausted"})
    assert run(FakeElasticsearch(), client) == 2
    assert run(FakeElasticsearch(), FakeClient(), ["not-an-ip"]) == 2


def test_exit_1_when_elasticsearch_refuses_a_write(run, batch):
    es = FakeElasticsearch(refuse={"198.51.100.10"})
    assert run(es, FakeClient({"198.51.100.10": batch["198.51.100.10"]})) == 1


def test_exit_1_when_elasticsearch_fails(run, batch, caplog):
    es = FakeElasticsearch(fail_bulk=True)
    assert run(es, FakeClient({"198.51.100.10": batch["198.51.100.10"]})) == 1
    assert "Elasticsearch failed" in caplog.text


def test_exit_1_when_the_file_cannot_be_read(monkeypatch, tmp_path, caplog):
    for name in ("ELASTICSEARCH_URL", "ELASTICSEARCH_API_KEY", "WHATOBLOCK_API_KEY"):
        monkeypatch.setenv(name, "x")
    monkeypatch.setattr(wsync, "Elasticsearch", lambda *args, **kwargs: FakeElasticsearch())
    assert wsync.main(["--file", str(tmp_path / "missing.txt")]) == 1
    assert "could not read" in caplog.text


@pytest.fixture
def small_plan(monkeypatch, batch):
    """main() against a local API that answers at most `room` addresses a run, one at a time."""
    api = {"room": 0, "answered": []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            ips = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["ips"]
            if len(ips) <= api["room"]:
                api["room"] -= len(ips)
                api["answered"] += ips
                results = [dict(batch["198.51.100.10"], ip=ip, input=ip) for ip in ips]
                status, body = 200, {"results": results}
            else:
                status, body = 429, {"code": "rate_limited", "message": "Too many requests."}
            raw = json.dumps(body).encode()
            self.send_response(status)
            if status == 429:
                self.send_header("Retry-After", "3000")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    for name in ("ELASTICSEARCH_URL", "ELASTICSEARCH_API_KEY", "WHATOBLOCK_API_KEY"):
        monkeypatch.setenv(name, "x")
    url = f"http://127.0.0.1:{httpd.server_address[1]}"
    monkeypatch.setattr(wsync, "Client", lambda key, batch_size: Client(key, url, batch_size))

    def start(es, room, *options):
        monkeypatch.setattr(wsync, "Elasticsearch", lambda *args, **kwargs: es)
        api["room"], api["answered"] = room, []
        status = wsync.main(["--batch-size", "2", *options])
        return status, api["answered"]

    yield start
    httpd.shutdown()


def events(*addresses):
    """A cluster whose events hold these addresses, the first the most often."""
    counts = range(len(addresses), 0, -1)
    buckets = [{"key": a, "doc_count": n} for a, n in zip(addresses, counts, strict=True)]
    return FakeElasticsearch(buckets={"f0": buckets})


IPS = [f"198.51.100.{i}" for i in range(6)]


def test_addresses_not_checked_go_first_on_the_next_run(small_plan, monkeypatch, tmp_path):
    monkeypatch.setattr(wsync, "STATE_DIR", str(tmp_path), raising=False)
    # The events hold the same addresses every hour, and the plan answers a third of them.
    runs = [small_plan(events(*IPS), room=2) for _ in range(4)]
    assert [answered for _, answered in runs] == [IPS[:2], IPS[2:4], IPS[4:], IPS[:2]]
    assert {status for status, _ in runs} == {2}


def test_left_addresses_are_asked_for_when_the_events_are_gone(small_plan, tmp_path):
    options = ["--state-dir", str(tmp_path / "state")]
    small_plan(events(*IPS[:4]), 2, *options)
    status, answered = small_plan(events(IPS[5]), 10, *options)
    assert (status, answered) == (0, [IPS[2], IPS[3], IPS[5]])
    # Nothing is left now.
    assert small_plan(events(IPS[0]), 10, *options) == (0, [IPS[0]])


def test_max_addresses_holds_with_addresses_left(small_plan, tmp_path):
    options = ["--state-dir", str(tmp_path), "--max-addresses", "4"]
    small_plan(events(*IPS[:4]), 2, *options)
    assert small_plan(events(IPS[4], IPS[5], IPS[0]), 10, *options)[1] == [*IPS[2:4], *IPS[4:]]


def test_each_job_keeps_its_own_addresses(small_plan, tmp_path):
    options = ["--state-dir", str(tmp_path)]
    small_plan(events(*IPS[:4]), 2, *options)
    other = small_plan(events(IPS[5]), 10, *options, "--field", "destination.ip")
    assert other == (0, [IPS[5]])
    assert small_plan(events(), 10, *options) == (0, IPS[2:4])


def test_only_addresses_the_api_did_not_get_to_are_kept(tmp_path):
    path = str(tmp_path / "pending.json")
    unchecked = {
        "a": "rate_limited",
        "b": "invalid_ip",
        "c": "quota_exhausted",
        "d": "bad_response",
        "e": "unavailable",
        "f": "client_error",
    }
    wsync.save_pending(path, unchecked)
    assert wsync.load_pending(path) == ["a", "c", "e"]


@pytest.mark.parametrize("content", ["", "{", "{}", "[1, null]", "7"])
def test_a_broken_state_file_is_no_failure(tmp_path, content):
    path = tmp_path / "pending.json"
    path.write_text(content)
    assert wsync.load_pending(str(path)) == []


def test_a_state_that_cannot_be_written_is_a_warning(small_plan, tmp_path, caplog):
    blocked = tmp_path / "file"
    blocked.write_text("")
    options = ["--state-dir", str(blocked)]
    # Nothing is left, so there is nothing to write.
    assert small_plan(events(*IPS[:2]), 10, *options) == (0, IPS[:2])
    assert "could not write" not in caplog.text
    assert small_plan(events(*IPS[:4]), 2, *options) == (2, IPS[:2])
    assert "could not write" in caplog.text


def test_no_state_file_stays_when_nothing_is_left(small_plan, tmp_path):
    options = ["--state-dir", str(tmp_path)]
    small_plan(events(*IPS[:4]), 2, *options)
    assert len(list(tmp_path.iterdir())) == 1
    small_plan(events(*IPS[:4]), 10, *options)
    assert list(tmp_path.iterdir()) == []


def test_a_full_disk_leaves_no_old_state(monkeypatch, tmp_path, caplog):
    path = str(tmp_path / "pending.json")
    wsync.save_pending(path, {"a": "rate_limited"})

    def full(value, f):
        f.write("[")
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(wsync.json, "dump", full)
    wsync.save_pending(path, {"b": "rate_limited"})
    assert list(tmp_path.iterdir()) == []
    assert "No space left on device" in caplog.text


def test_a_state_in_a_folder_that_cannot_be_written_is_not_used(monkeypatch, tmp_path, caplog):
    path = str(tmp_path / "pending.json")
    wsync.save_pending(path, {"a": "rate_limited"})
    # os.access and not chmod, as root may write everywhere.
    monkeypatch.setattr(wsync.os, "access", lambda name, mode: False)
    assert wsync.load_pending(path) == []
    assert "is not used" in caplog.text


def test_a_batch_that_always_fails_does_not_hold_up_the_rest(monkeypatch, tmp_path):
    class Poisoned:
        def batches(self, addresses):
            for i in range(0, len(addresses), 2):
                if IPS[0] in addresses[i : i + 2]:
                    yield Lookup(unchecked=dict.fromkeys(addresses[i:], "unavailable"))
                    return
                answered.extend(addresses[i : i + 2])
                yield Lookup(answers={}, unchecked={})

    answered = []
    for name in ("ELASTICSEARCH_URL", "ELASTICSEARCH_API_KEY", "WHATOBLOCK_API_KEY"):
        monkeypatch.setenv(name, "x")
    monkeypatch.setattr(wsync, "Elasticsearch", lambda *args, **kwargs: events(*IPS))
    monkeypatch.setattr(wsync, "Client", lambda *args, **kwargs: Poisoned())
    options = ["--state-dir", str(tmp_path), "--batch-size", "2"]
    assert wsync.main(options) == 2
    assert answered == []
    assert wsync.main(options) == 2
    assert answered == IPS[2:]


def test_two_runs_at_once_never_leave_half_a_state(tmp_path):
    path = str(tmp_path / "pending.json")
    torn = []

    def write(n):
        for _ in range(100):
            wsync.save_pending(path, dict.fromkeys(IPS[:n], "rate_limited"))
            with open(path, encoding="utf-8") as f:
                try:
                    json.load(f)
                except ValueError:
                    torn.append(n)

    threads = [threading.Thread(target=write, args=(n,)) for n in (1, 2, 3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert torn == []
    assert [p.name for p in tmp_path.iterdir()] == ["pending.json"]
