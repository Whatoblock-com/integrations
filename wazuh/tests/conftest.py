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
