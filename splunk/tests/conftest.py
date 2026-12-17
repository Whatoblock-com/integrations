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

import whatoblock_api  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures")
# The recorded answers are from 17 December 2026, so the tests run at that time.
NOW = datetime(2026, 12, 17, 10, 30, tzinfo=UTC)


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


class FakeResponse(io.BytesIO):
    status = 200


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
        body = json.dumps(answer["body"]).encode()
        if answer["status"] == 200:
            return FakeResponse(body)
        headers = http.client.HTTPMessage()
        for name, value in answer["headers"].items():
            headers[name] = value
        raise urllib.error.HTTPError(
            request.full_url, answer["status"], "error", headers, io.BytesIO(body)
        )

    def sent(self, index):
        return json.loads(self.requests[index].data)["ips"]


@pytest.fixture
def sleeps():
    return []


@pytest.fixture
def make_client(sleeps):
    def make(*answers, batch_size=50):
        api = FakeAPI(*answers)
        client = whatoblock_api.Client(
            api_key="test-key",
            user_agent="whatoblock-splunk/test",
            batch_size=batch_size,
            urlopen=api,
            sleep=sleeps.append,
            # Ten seconds pass between requests, so pacing never waits unless a test says so.
            clock=itertools.count(0, 10).__next__,
        )
        return client, api

    return make
