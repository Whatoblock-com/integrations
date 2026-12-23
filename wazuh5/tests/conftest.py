import copy
import importlib.util
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
import responses

ROOT = Path(__file__).parent.parent
FIXTURES = Path(__file__).parent / "fixtures"
# The API answers were recorded on 17 December 2026 around 10:35 UTC, the indexer answers from
# Wazuh 5.0.0 the same day.
NOW = datetime(2026, 12, 17, 11, 0, tzinfo=timezone.utc).timestamp()
INDEXER = "https://localhost:9200"
API = "https://api.whatoblock.com/v1/ip"

# Documentation networks (RFC 5737, RFC 3849) stand in for public addresses in the fixtures.
# 192.0.2.0/24 stays non public: the tests use it for addresses that are skipped.
TEST_NETS = [
    ipaddress.ip_network(n) for n in ("198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]

# What the API answers for each input, from its own routable test: the address it looks up, or None
# when it answers not_globally_routable or refuses the input. IANA special purpose addresses that
# are globally reachable, and 2000::1 and 3ffe::1 (assigned to no network) stand in for public ones.
API_ROUTING = [
    ("10.0.0.1", None),
    ("192.0.2.1", None),
    ("224.0.0.251", None),
    ("239.255.255.250", None),
    ("192.0.0.8", None),
    ("192.0.0.9", "192.0.0.9"),
    ("192.0.0.10", "192.0.0.10"),
    ("192.0.0.170", None),
    ("192.88.99.1", "192.88.99.1"),
    ("192.31.196.1", "192.31.196.1"),
    ("192.52.193.1", "192.52.193.1"),
    ("192.175.48.1", "192.175.48.1"),
    ("100.64.0.1", None),
    ("240.0.0.1", None),
    ("255.255.255.255", None),
    ("0.1.2.3", None),
    ("0.0.0.0", None),
    ("127.0.0.1", None),
    ("169.254.1.1", None),
    ("172.16.0.1", None),
    ("192.168.1.1", None),
    ("198.18.0.1", None),
    ("198.51.100.1", None),
    ("203.0.113.1", None),
    ("::ffff:10.0.0.1", None),
    ("::ffff:192.0.0.9", "192.0.0.9"),
    ("::FFFF:192.0.0.10", "192.0.0.10"),
    ("64:ff9b::a00:1", None),
    ("64:ff9b::c000:201", None),
    ("64:ff9b::c000:9", "192.0.0.9"),
    ("64:ff9b::c000:a", "192.0.0.10"),
    ("64:FF9B::C000:9", "192.0.0.9"),
    ("2002:a00:1::1", None),
    ("2002:c000:201::1", None),
    ("2002:c000:9::1", "192.0.0.9"),
    ("2002:c000:a:1::1", "192.0.0.10"),
    ("2001:0:4136:e378:8000:63bf:f5ff:fffe", None),
    ("2001:0:4136:e378:8000:63bf:3fff:fdd2", None),
    ("2001:0:4136:e378:8000:63bf:3fff:fff6", "192.0.0.9"),
    ("2001::3fff:fff5", "192.0.0.10"),
    ("::a00:1", None),
    ("::c000:9", None),
    ("::192.0.0.9", None),
    ("::", None),
    ("::1", None),
    ("3fff::1", None),
    ("4000::1", None),
    ("5f00::1", None),
    ("2001:db8::1", None),
    ("fc00::1", None),
    ("fd12:3456::1", None),
    ("fe80::1", None),
    ("fec0::1", None),
    ("ff02::1", None),
    ("ff0e::1", None),
    ("64:ff9b:1::1", None),
    ("2001:2::1", None),
    ("2001:3::1", "2001:3::1"),
    ("2001:4:112::1", "2001:4:112::1"),
    ("2001:10::1", None),
    ("2001:20::1", "2001:20::1"),
    ("2001:30::1", "2001:30::1"),
    ("2001:1::1", "2001:1::1"),
    ("2001:1::2", "2001:1::2"),
    ("2001:1::3", "2001:1::3"),
    ("2001:1::4", None),
    ("2001:100::1", None),
    ("100::1", None),
    ("2000::1", "2000::1"),
    ("3ffe::1", "3ffe::1"),
    ("3ffe:0:0:0:0:0:0:1", "3ffe::1"),
    ("3FFE::A", "3ffe::a"),
    ("2001:db8::1%eth0", None),
    ("fe80::1%eth0", None),
    ("3ffe::1%1", None),
    ("192.0.0.9%eth0", None),
    ("1.2.3", None),
    ("010.0.0.1", None),
    ("192.0.0.9/32", None),
    ("not an address", None),
]

# Every field the integration reads, and values of the wrong type for it (None is allowed for some).
FIELDS_READ = [
    "ip",
    "verdict",
    "score",
    "reasons",
    "earlier_reasons",
    "valid_until",
    "first_seen",
    "last_seen",
    "shared_exit",
    "country",
    "evidence_url",
    "asn",
    "asn.number",
    "asn.name",
    "usage",
    "usage.type",
    "tags",
    "tags.0",
    "tags.0.name",
]
WRONG_VALUES = [5, "x", [1], None]


def with_value(entry, path, value):
    """A copy of an answer with the field at `path` (dots, list indexes) set to `value`."""
    entry = copy.deepcopy(entry)
    *parents, last = path.split(".")
    target = entry
    for part in parents:
        target = target[int(part)] if isinstance(target, list) else target[part]
    if isinstance(target, list):
        target[int(last)] = value
    else:
        target[last] = value
    return entry


def as_public(check):
    """Wrap a public address check so that the documentation stand ins count as public."""

    def wrapped(value):
        ip = ipaddress.ip_address(value) if isinstance(value, str) else value
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return any(ip in net for net in TEST_NETS) or check(value)

    return wrapped


def load(name):
    return json.loads((FIXTURES / name).read_text())


@pytest.fixture
def module(monkeypatch, clock):
    spec = importlib.util.spec_from_file_location(
        "whatoblock_wazuh5", ROOT / "whatoblock-wazuh5.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "is_public", as_public(module.is_public))
    monkeypatch.setattr(module.time, "time", clock.time)
    monkeypatch.setattr(module.time, "sleep", clock.sleep)
    return module


@pytest.fixture
def clock():
    """Fixed time, and sleeps recorded instead of slept."""

    class Clock:
        now = NOW
        slept = []

        def time(self):
            return self.now

        def sleep(self, seconds):
            self.slept.append(seconds)

    return Clock()


@pytest.fixture
def http():
    with responses.RequestsMock() as mock:
        yield mock


@pytest.fixture
def batch():
    body = load("api/batch.json")
    # The recorded batch also held a private and an invalid entry, which are never sent.
    body["results"] = [entry for entry in body["results"] if entry["ip"] != "10.0.0.5"]
    body["errors"] = []
    return body


def answer_from(batch):
    """A callback for responses that answers a batch with the recorded entries of the addresses."""
    entries = {entry["ip"]: entry for entry in batch["results"]}

    def callback(request):
        sent = json.loads(request.body)["ips"]
        body = dict(batch, results=[entries[ip] for ip in sent], counted=len(sent))
        return 200, {}, json.dumps(body)

    return callback


def findings(*addresses):
    """A findings search answer, in the shape Wazuh 5.0.0 gave, with one page of addresses."""
    body = load("indexer/findings-agg.json")
    buckets = [{"key": {"address": address}, "doc_count": 1} for address in addresses]
    body["aggregations"]["addresses"]["buckets"] = buckets
    if addresses:
        body["aggregations"]["addresses"]["after_key"] = {"address": addresses[-1]}
    else:
        del body["aggregations"]["addresses"]["after_key"]
    return body


def hits(name, documents=None):
    """A search answer of the content indices, recorded or with other documents."""
    body = load(f"indexer/{name}")
    if documents is not None:
        template = body["hits"]["hits"][0] if body["hits"]["hits"] else {"_source": {}}
        body["hits"]["hits"] = []
        for document in documents:
            hit = copy.deepcopy(template)
            hit["_source"]["document"] = document
            body["hits"]["hits"].append(hit)
    return body


class ContentManager:
    """The Wazuh indexer as whatoblock-wazuh5 uses it: the content indices, the Content Manager
    and the detectors, kept in memory. Search answers have the shape Wazuh 5.0.0 recorded."""

    def __init__(self):
        self.calls = []
        self.integration = None
        self.custom_rules = []
        self.decoder = None
        self.rules = {}
        self.policy = hits("policy-draft.json")["hits"]["hits"][0]["_source"]["document"]
        self.policy["root_decoder"] = None
        self.detectors = []
        # Changes waiting in the draft and test spaces, one of them someone else's.
        self.waiting = {"draft": [("decoders", "someone-elses-decoder", "add")], "test": []}
        self.addresses = ()
        self.ids = (f"id-{n}" for n in range(1, 1000))

    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        kind = path.split("/")[-1]
        if path == "/wazuh-findings-v5-*/_search":
            composite = body["aggs"]["addresses"]["composite"]
            return findings() if "after" in composite else findings(*self.addresses)
        if path.endswith("/_search") and path.startswith("/wazuh-threatintel-"):
            return self.search(path.split("-")[2].split("/")[0], body["query"]["bool"]["filter"])
        if path == "/_plugins/_security_analytics/detectors/_search":
            answer = hits("detectors-search.json")
            answer["hits"]["hits"] = [answer["hits"]["hits"][0], *self.detectors]
            return answer
        if path == "/_plugins/_security_analytics/detectors":
            self.detectors.append({"_id": "detector-1", "_source": dict(body)})
            return {"_id": "detector-1", "_version": 1, "detector": body}
        if path.startswith("/_plugins/_security_analytics/detectors/") and method == "DELETE":
            self.detectors = [d for d in self.detectors if d["_id"] != kind]
            return {"_id": kind, "_version": 3}
        if path.startswith("/_plugins/_security_analytics/detectors/"):
            self.detectors[0]["_source"] = dict(body)
            return {"_id": kind, "_version": 2, "detector": body}
        if path.startswith("/_plugins/_content_manager/promote"):
            return self.promote(method, path, body)
        if path == "/_plugins/_content_manager/policy/draft":
            self.policy.update(body["resource"])
            self.waiting["draft"].append(("policy", self.policy["id"], "update"))
            return {"message": "4acfc4c2-7f97-3c9a-b15d-23a2114b3e8d", "status": 200}
        return self.write(method, path, body)

    def search(self, kind, filters):
        space = filters[0]["term"]["space.name"]
        if kind == "integrations":
            if space == "custom":
                document = self.integration and dict(self.integration, rules=self.custom_rules)
            else:
                document = self.integration
            return hits("integration-draft.json", [document] if document else [])
        if kind == "decoders":
            return hits("decoder-draft.json", [self.decoder] if self.decoder else [])
        if kind == "policies":
            return hits("policy-draft.json", [self.policy])
        if "terms" in filters[1]:
            found = [self.rules[id] for id in filters[1]["terms"]["document.id"]]
        else:
            title = filters[1]["term"]["document.metadata.title"]
            found = [rule for rule in self.rules.values() if rule["metadata"]["title"] == title]
        return hits("rules-draft.json", found[:1] if "term" in filters[1] else found)

    def write(self, method, path, body):
        kind = path.split("/")[3]
        if method == "POST":
            id = next(self.ids)
            document = dict(body["resource"], id=id)
            if kind == "integrations":
                self.integration = dict(document, rules=[], decoders=[], kvdbs=[])
            elif kind == "decoders":
                self.decoder = document
                self.integration["decoders"].append(id)
            else:
                self.rules[id] = document
                self.integration["rules"].append(id)
                self.waiting["draft"].append(("integrations", self.integration["id"], "update"))
            self.waiting["draft"].append((kind, id, "add"))
            return {"message": id, "status": 201}
        id = path.split("/")[4]
        if method == "PUT":
            if kind == "decoders":
                self.decoder = dict(body["resource"], id=id)
            else:
                self.rules[id] = dict(body["resource"], id=id)
            self.waiting["draft"].append((kind, id, "update"))
        elif kind == "integrations":
            assert not self.integration["rules"] and not self.integration["decoders"]
            self.integration = None
            self.waiting["draft"].append(("integrations", id, "remove"))
        elif kind == "decoders":
            assert self.policy["root_decoder"] != id
            self.decoder = None
            self.integration["decoders"].remove(id)
            self.waiting["draft"].append(("decoders", id, "remove"))
        else:
            del self.rules[id]
            self.integration["rules"].remove(id)
            self.waiting["draft"].append(("rules", id, "remove"))
            self.waiting["draft"].append(("integrations", self.integration["id"], "update"))
        return {"message": id, "status": 200}

    def promote(self, method, path, body):
        if method == "GET":
            changes = {kind: [] for kind in ("kvdbs", "rules", "decoders", "filters")}
            changes.update(integrations=[], policy=[])
            for kind, id, operation in dict.fromkeys(self.waiting[path.split("=")[1]]):
                changes[kind].append({"id": id, "operation": operation})
            return {"changes": changes}
        promoted = [
            (kind, change["id"], change["operation"])
            for kind, entries in body["changes"].items()
            for change in entries
        ]
        space = body["space"]
        self.waiting[space] = [change for change in self.waiting[space] if change not in promoted]
        if space == "draft":
            self.waiting["test"] += promoted
        else:
            self.custom_rules = list(self.integration["rules"]) if self.integration else []
        return {"message": "Promotion completed successfully.", "status": 200}


@pytest.fixture
def indexer(module, monkeypatch):
    content_manager = ContentManager()
    monkeypatch.setattr(module, "Indexer", lambda *args: content_manager)
    return content_manager
