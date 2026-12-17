import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
import responses

ROOT = Path(__file__).parent.parent
FIXTURES = Path(__file__).parent / "fixtures"
# The answers were recorded on 17 December 2026 around 10:35 UTC.
NOW = datetime(2026, 12, 17, 11, 0, tzinfo=timezone.utc).timestamp()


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
