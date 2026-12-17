from datetime import datetime, timezone

import pytest

from whatoblock_elastic import sync as wsync
from whatoblock_elastic.api import Lookup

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
    def __init__(self, buckets=None, missing=()):
        self.indices = FakeIndices()
        self.buckets = buckets or {}
        self.missing = set(missing)
        self.operations = []
        self.searches = []
        self.deleted_by_query = []

    def search(self, **kwargs):
        self.searches.append(kwargs)
        aggregations = {
            name: {"addresses": {"buckets": self.buckets.get(name, [])}} for name in kwargs["aggs"]
        }
        return {"aggregations": aggregations}

    def bulk(self, operations):
        self.operations.extend(operations)
        items = []
        for op in operations:
            if "index" in op:
                items.append({"index": {"_id": op["index"]["_id"], "status": 201}})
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
    def __init__(self, answers, unchecked=None):
        self.result = Lookup(answers, unchecked or {})
        self.asked = None

    def lookup(self, addresses):
        self.asked = list(addresses)
        return self.result


@pytest.fixture
def batch(fixture):
    return {answer["ip"]: answer for answer in fixture("batch.json")["results"]}


def test_only_malicious_by_default(batch):
    es = FakeElasticsearch()
    counts, unchecked = wsync.sync(es, FakeClient(batch), list(batch), now=NOW)
    actions = es.actions()
    assert {ip for ip, action in actions.items() if action == "index"} == {
        "222.140.182.96",
        "180.232.224.10",
    }
    # Everything else loses an indicator it may hold from an earlier run.
    assert actions["23.191.200.64"] == "delete"
    assert actions["1.1.1.1"] == "delete"
    assert actions["178.129.134.55"] == "delete"
    assert counts["written"] == 2
    assert counts["malicious"] == 2 and counts["suspicious"] == 3
    assert unchecked == {}


def test_suspicious_only_while_valid_until_lies_ahead(batch):
    es = FakeElasticsearch()
    wsync.sync(es, FakeClient(batch), list(batch), include_suspicious=True, now=NOW)
    actions = es.actions()
    assert actions["23.191.200.64"] == "index"  # valid until 24 December
    assert actions["136.158.30.165"] == "delete"  # valid until 15 December, context now
    assert actions["2605:a140:2087:4287::1"] == "delete"
    assert actions["1.1.1.1"] == "delete"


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
    assert set(es.actions()) == {"222.140.182.96", "23.191.200.64"}
    assert left == {"136.158.30.165": "quota_exhausted", "1.1.1.1": "quota_exhausted"}


def test_missing_indicator_on_delete_is_not_a_failure(batch):
    es = FakeElasticsearch(missing={"1.1.1.1", "178.129.134.55"})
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
    doc = wsync.to_document(batch["222.140.182.96"], NOW)
    assert doc["event"] == {"kind": "enrichment", "category": ["threat"], "type": ["indicator"]}
    assert doc["threat"]["feed"]["name"] == "whatoblock IP Intelligence"
    indicator = doc["threat"]["indicator"]
    assert indicator["type"] == "ipv4-addr"
    assert indicator["ip"] == "222.140.182.96"
    assert indicator["confidence"] == "High"
    assert indicator["first_seen"] == "2026-12-06T00:00:00Z"
    assert indicator["last_seen"] == "2026-12-07T03:00:00Z"
    assert indicator["modified_at"] == "2026-12-17T10:00:00Z"
    assert indicator["sightings"] == 83
    assert indicator["as"] == {
        "number": 4837,
        "organization": {"name": "CHINA UNICOM China169 Backbone"},
    }
    assert indicator["geo"] == {"country_iso_code": "CN"}
    assert indicator["description"] == (
        "whatoblock malicious, score 88, valid until 2027-01-05T02:00:00Z: "
        "c2_server, malicious_behaviour, scanning"
    )
    assert doc["whatoblock"]["valid_until"] == "2027-01-05T02:00:00Z"
    assert "family_mozi" in doc["whatoblock"]["tags"]


def test_suspicious_document_carries_earlier_reasons(batch):
    doc = wsync.to_document(batch["23.191.200.64"], NOW)
    assert doc["threat"]["indicator"]["confidence"] == "Medium"
    assert "(earlier: " in doc["threat"]["indicator"]["description"]


def test_ipv6_indicator_type(batch):
    answer = dict(batch["2605:a140:2087:4287::1"], verdict="malicious")
    assert wsync.to_document(answer, NOW)["threat"]["indicator"]["type"] == "ipv6-addr"


def test_addresses_from_events_most_frequent_public_first():
    es = FakeElasticsearch(
        buckets={
            "f0": [
                {"key": "198.51.100.7", "doc_count": 3},
                {"key": "222.140.182.96", "doc_count": 40},
                {"key": "100.64.1.1", "doc_count": 99},
            ],
            "f1": [
                {"key": "180.232.224.10", "doc_count": 20},
                {"key": "222.140.182.96", "doc_count": 5},
                {"key": "2001:db8::1", "doc_count": 50},
            ],
        }
    )
    addresses = wsync.addresses_from_events(
        es, "logs-*", ["source.ip", "destination.ip"], "now-1h", 10
    )
    # 198.51.100.7 and 2001:db8::1 are documentation ranges, 100.64.1.1 shared address space.
    assert addresses == ["222.140.182.96", "180.232.224.10"]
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
        buckets={"f0": [{"key": f"222.140.182.{i}", "doc_count": 100 - i} for i in range(5)]}
    )
    assert wsync.addresses_from_events(es, "logs-*", ["source.ip"], "now-1h", 2) == [
        "222.140.182.0",
        "222.140.182.1",
    ]


def test_addresses_from_file(tmp_path):
    path = tmp_path / "ips.txt"
    path.write_text("# watch list\n222.140.182.96\n\n2605:a140:2087:4287::1\n1.1.1.1\n")
    assert wsync.addresses_from_file(path, 2) == ["222.140.182.96", "2605:a140:2087:4287::1"]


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
