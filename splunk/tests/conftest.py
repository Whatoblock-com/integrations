import http.client
import io
import itertools
import json
import os
import sys
import urllib.error
from datetime import UTC, datetime

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "TA-whatoblock", "bin")
sys.path.insert(0, BIN)
sys.path.insert(0, os.path.join(BIN, "lib"))

import whatoblock_api  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures")
# The recorded answers are from 17 December 2026, so the tests run at that time.
NOW = datetime(2026, 12, 17, 10, 30, tzinfo=UTC)
# The fixtures use documentation addresses. These two networks and 2001:db8::/32 stand in for
# public addresses in the tests, 192.0.2.0/24 stays a documentation network.
STAND_INS = {"198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"}


@pytest.fixture(autouse=True)
def documentation_networks_are_public(monkeypatch):
    def public(table):
        return tuple((cidr, routable or cidr in STAND_INS) for cidr, routable in table)

    rules = {
        4: whatoblock_api._rules(public(whatoblock_api.SPECIAL_IPV4)),
        6: whatoblock_api._rules(public(whatoblock_api.SPECIAL_IPV6)),
    }
    monkeypatch.setattr(whatoblock_api, "RULES", rules)


def recorded(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return json.load(f)


def batch_of(*names):
    """A batch answer made of recorded single answers."""
    return {
        "status": 200,
        "headers": {},
        "body": {
            "results": [recorded(n)["body"] for n in names],
            "errors": [],
            "duplicates": [],
            "counted": len(names),
            "remaining": None,
        },
    }


def answer(status, body=b"", **headers):
    """An answer given as raw bytes (or JSON for a dict) with headers."""
    return {"status": status, "headers": headers, "raw": body}


class FakeResponse(io.BytesIO):
    def __init__(self, body, headers):
        super().__init__(body)
        self.status = 200
        self.headers = headers


class FakeAPI:
    """Stands in for urlopen: answers each request with the next recorded answer."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []

    def __call__(self, request, timeout):
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, str):
            answer = recorded(answer)
        if "raw" in answer:
            body = answer["raw"]
            body = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
        else:
            body = json.dumps(answer["body"]).encode()
        headers = http.client.HTTPMessage()
        for name, value in answer["headers"].items():
            headers[name] = value
        if answer["status"] == 200:
            return FakeResponse(body, headers)
        raise urllib.error.HTTPError(
            request.full_url, answer["status"], "error", headers, io.BytesIO(body)
        )

    def sent(self, index):
        return json.loads(self.requests[index].data)["ips"]


@pytest.fixture
def sleeps():
    return []


@pytest.fixture
def holds(tmp_path):
    return whatoblock_api.Holds(str(tmp_path / "var" / "holds.json"))


@pytest.fixture
def make_client(sleeps, holds):
    def make(*answers, batch_size=50, api_key="test-key"):
        api = FakeAPI(*answers)
        client = whatoblock_api.Client(
            api_key=api_key,
            user_agent="whatoblock-splunk/test",
            batch_size=batch_size,
            urlopen=api,
            sleep=sleeps.append,
            # Ten seconds pass between requests, so pacing never waits unless a test says so.
            clock=itertools.count(0, 10).__next__,
            holds=holds,
        )
        return client, api

    return make
