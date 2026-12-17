import json
import os
import sys
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest
import stix2
from requests.structures import CaseInsensitiveDict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from pycti import OpenCTIConnectorHelper  # noqa: E402

from whatoblock.client import WhatoblockClient  # noqa: E402
from whatoblock.connector import WhatoblockConnector  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
# The recorded answers are from 17 December 2026, so the tests run at that time.
NOW = datetime(2026, 12, 17, 10, 30, tzinfo=UTC)


def recorded(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return json.load(f)


class FakeResponse:
    def __init__(self, record):
        self.status_code = record["status"]
        self.headers = CaseInsensitiveDict(record["headers"])
        self._body = record["body"]

    def json(self):
        if isinstance(self._body, str):
            raise ValueError("not JSON")
        return self._body


class FakeSession:
    """Answers each GET with the next recorded answer (or raises it if it is an exception)."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.headers = {}
        self.urls = []

    def get(self, url, timeout):
        self.urls.append(url)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return FakeResponse(recorded(answer) if isinstance(answer, str) else answer)


@pytest.fixture
def sleeps():
    return []


@pytest.fixture
def make_client(sleeps):
    def make(*answers):
        session = FakeSession(*answers)
        client = WhatoblockClient(
            api_key="test-key",
            user_agent="whatoblock-opencti/test",
            session=session,
            sleep=sleeps.append,
        )
        return client, session

    return make


@pytest.fixture
def helper():
    helper = MagicMock()
    helper.connect_scope = "IPv4-Addr,IPv6-Addr"
    helper.api.indicator.read.return_value = None
    helper.stix2_create_bundle.side_effect = OpenCTIConnectorHelper.stix2_create_bundle
    helper.sent = []
    helper.send_stix2_bundle.side_effect = lambda bundle, **kwargs: helper.sent.append(
        json.loads(bundle)
    )
    return helper


@pytest.fixture
def make_connector(helper, make_client):
    def make(*answers, suspicious_indicators=False):
        client, _ = make_client(*answers)
        connector = WhatoblockConnector(
            helper,
            client,
            max_tlp="TLP:AMBER",
            suspicious_indicators=suspicious_indicators,
        )
        connector.now = lambda: NOW
        return connector

    return make


def message(ip, entity_type="IPv4-Addr", labels=(), markings=(), playbook=False):
    """An enrichment message as pycti hands it to the callback."""
    observable = stix2.IPv6Address if entity_type == "IPv6-Addr" else stix2.IPv4Address
    stix_entity = json.loads(observable(value=ip).serialize())
    data = {
        "entity_id": "internal-id",
        "enrichment_entity": {
            "id": "internal-id",
            "entity_type": entity_type,
            "observable_value": ip,
            "objectLabel": [{"id": f"label-{v}", "value": v} for v in labels],
            "objectMarking": [
                {
                    "definition_type": "TLP",
                    "definition": m,
                    "standard_id": f"marking-definition--{i}",
                }
                for i, m in enumerate(markings)
            ],
        },
        "stix_entity": stix_entity,
        "stix_objects": [stix_entity],
    }
    if not playbook:
        data["event_type"] = "INTERNAL_ENRICHMENT"
    return data
