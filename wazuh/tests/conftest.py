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
# The answers were recorded on 17 December 2026 around 10:35 UTC.
NOW = datetime(2026, 12, 17, 11, 0, tzinfo=timezone.utc).timestamp()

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


def load_script(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def answer():
    def load(name):
        return json.loads((FIXTURES / "api" / name).read_text())

    return load


@pytest.fixture
def api():
    with responses.RequestsMock() as mock:
        yield mock


@pytest.fixture
def clock(monkeypatch):
    """Fixed time, and sleeps recorded instead of slept."""

    class Clock:
        now = NOW
        slept = []

        def time(self):
            return self.now

        def sleep(self, seconds):
            self.slept.append(seconds)

    return Clock()
