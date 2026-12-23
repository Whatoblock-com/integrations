import json
from pathlib import Path

import pytest

from whatoblock_elastic import addresses

FIXTURES = Path(__file__).parent / "fixtures"
# The fixtures use documentation addresses. These two networks and 2001:db8::/32 stand in for
# public addresses in the tests, 192.0.2.0/24 stays a documentation network. Tests marked
# real_rules use the rules as they are.
STAND_INS = {"198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"}


@pytest.fixture
def fixture():
    def load(name):
        return json.loads((FIXTURES / name).read_text())

    return load


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    slept = []
    monkeypatch.setattr("whatoblock_elastic.api.time.sleep", slept.append)
    return slept


@pytest.fixture(autouse=True)
def documentation_networks_are_public(request, monkeypatch):
    if request.node.get_closest_marker("real_rules"):
        return

    def public(table):
        return tuple((cidr, routable or cidr in STAND_INS) for cidr, routable in table)

    rules = {
        4: addresses.rules(public(addresses.SPECIAL_IPV4)),
        6: addresses.rules(public(addresses.SPECIAL_IPV6)),
    }
    monkeypatch.setattr(addresses, "RULES", rules)
