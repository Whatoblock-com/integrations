import importlib.util
import json
from pathlib import Path

import pytest
import requests
import responses
from responses import matchers

ROOT = Path(__file__).parent.parent
FIXTURES = Path(__file__).parent / "fixtures"
FEED = "https://api.whatoblock.com/v1/blocklists/bl-rec000000001/feed"
OPENSEARCH = "https://opensearch.example:9200"
SOURCES = OPENSEARCH + "/_plugins/_security_analytics/threat_intel/sources"
# The OpenSearch answers were recorded from OpenSearch 3.10.1 on 17 December 2026.
SOURCE_ID = "SBX_g6IBnm0QBdR61LRY"
PLAIN = "text/plain; charset=utf-8"


def load_script():
    spec = importlib.util.spec_from_file_location(
        "whatoblock_opensearch_feed", ROOT / "whatoblock-opensearch-feed.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def recorded(name):
    return json.loads((FIXTURES / "opensearch" / f"{name}.json").read_text())


def feed_body(name):
    return (FIXTURES / "feed" / name).read_text()


@pytest.fixture
def tool(tmp_path, monkeypatch):
    module = load_script()
    slept = []
    monkeypatch.setattr(module.time, "sleep", slept.append)
    monkeypatch.setenv("OPENSEARCH_USERNAME", "admin")
    monkeypatch.setenv("OPENSEARCH_PASSWORD", "secret")
    (tmp_path / "api-key").write_text("test-key\n")

    class Tool:
        state = tmp_path / "state" / "bl-rec000000001.json"
        sleeps = slept

        def run(self):
            return module.main(
                [
                    "bl-rec000000001",
                    "--api-key-file",
                    str(tmp_path / "api-key"),
                    "--opensearch",
                    OPENSEARCH,
                    "--state-dir",
                    str(tmp_path / "state"),
                ]
            )

        def save_state(self, **state):
            self.state.parent.mkdir(exist_ok=True)
            self.state.write_text(json.dumps(state))

    return Tool()


@pytest.fixture
def http():
    with responses.RequestsMock() as mock:
        yield mock


def uploaded(call):
    body = json.loads(call.request.body)
    return [(ioc["type"], ioc["value"]) for ioc in body["source"]["ioc_upload"]["iocs"]]


def test_parse_feed_keeps_single_addresses():
    module = load_script()
    addresses, networks = module.parse_feed(
        "# comment\n\n198.51.100.7\n203.0.113.0/24\n203.0.113.25/32\n198.51.100.7\n2001:db8:5::5\n"
    )
    assert addresses == ["198.51.100.7", "203.0.113.25", "2001:db8:5::5"]
    assert networks == 1


def test_first_run_creates_the_source(tool, http, capsys):
    http.post(SOURCES + "/_search", json=recorded("search-none"))
    http.get(
        FEED,
        body=feed_body("plain.txt"),
        headers={"ETag": '"v1"', "X-Feed-Entries": "4"},
        content_type=PLAIN,
        match=[matchers.header_matcher({"X-API-Key": "test-key"})],
    )
    create = http.post(SOURCES, json=recorded("create"), status=201)

    assert tool.run() == 0

    assert uploaded(create.calls[0]) == [
        ("ipv4-addr", "198.51.100.7"),
        ("ipv4-addr", "203.0.113.25"),
        ("ipv4-addr", "192.0.2.44"),
        ("ipv6-addr", "2001:db8:5::5"),
    ]
    body = json.loads(create.calls[0].request.body)
    assert body["type"] == "IOC_UPLOAD"
    assert body["name"] == "whatoblock bl-rec000000001"
    assert json.loads(tool.state.read_text()) == {"source_id": SOURCE_ID, "etag": '"v1"'}
    summary = json.loads(capsys.readouterr().out)
    assert summary["changed"] is True
    assert summary["iocs"] == 4


def test_unchanged_feed_is_not_uploaded(tool, http, capsys):
    tool.save_state(source_id=SOURCE_ID, etag='"v1"')
    http.get(f"{SOURCES}/{SOURCE_ID}", json=recorded("get"))
    http.get(FEED, status=304, match=[matchers.header_matcher({"If-None-Match": '"v1"'})])

    assert tool.run() == 0
    assert json.loads(capsys.readouterr().out)["changed"] is False


def test_changed_feed_replaces_the_iocs(tool, http):
    tool.save_state(source_id=SOURCE_ID, etag='"v1"')
    http.get(f"{SOURCES}/{SOURCE_ID}", json=recorded("get"))
    http.get(
        FEED, body=feed_body("plain-changed.txt"), headers={"ETag": '"v2"'}, content_type=PLAIN
    )
    put = http.put(f"{SOURCES}/{SOURCE_ID}", json=recorded("put"))

    assert tool.run() == 0
    assert uploaded(put.calls[0]) == [("ipv4-addr", "203.0.113.25"), ("ipv4-addr", "192.0.2.44")]
    assert json.loads(tool.state.read_text())["etag"] == '"v2"'


def test_source_deleted_by_hand_is_found_by_name(tool, http):
    tool.save_state(source_id="gone", etag='"v1"')
    http.get(f"{SOURCES}/gone", json=recorded("get-404"), status=404)
    http.post(SOURCES + "/_search", json=recorded("search"))
    # The source found by name gets the whole feed, not a 304 for the old ETag.
    http.get(FEED, body=feed_body("plain.txt"), headers={"ETag": '"v1"'}, content_type=PLAIN)
    put = http.put(f"{SOURCES}/{SOURCE_ID}", json=recorded("put"))

    assert tool.run() == 0
    assert put.call_count == 1
    assert "If-None-Match" not in http.calls[2].request.headers


def test_empty_feed_deletes_the_source(tool, http, capsys):
    tool.save_state(source_id=SOURCE_ID, etag='"v1"')
    http.get(f"{SOURCES}/{SOURCE_ID}", json=recorded("get"))
    http.get(FEED, body="", headers={"ETag": '"empty"', "X-Feed-Entries": "0"}, content_type=PLAIN)
    delete = http.delete(f"{SOURCES}/{SOURCE_ID}", json=recorded("delete"))

    assert tool.run() == 0
    assert delete.call_count == 1
    assert json.loads(tool.state.read_text())["source_id"] is None
    assert json.loads(capsys.readouterr().out)["iocs"] == 0


def test_network_entries_are_left_out(tool, http, capsys):
    http.post(SOURCES + "/_search", json=recorded("search-none"))
    http.get(FEED, body=feed_body("aggregated.txt"), headers={"ETag": '"v1"'}, content_type=PLAIN)
    create = http.post(SOURCES, json=recorded("create"), status=201)

    assert tool.run() == 0
    assert uploaded(create.calls[0]) == [
        ("ipv4-addr", "198.51.100.7"),
        ("ipv4-addr", "203.0.113.25"),
    ]
    out = capsys.readouterr()
    assert json.loads(out.out)["networks_left_out"] == 1
    assert "/24 aggregation" in out.err


def test_feed_error_leaves_the_source_alone(tool, http, capsys):
    tool.save_state(source_id=SOURCE_ID, etag='"v1"')
    http.get(f"{SOURCES}/{SOURCE_ID}", json=recorded("get"))
    http.get(FEED, body=feed_body("feed-not-found.json"), status=404)

    assert tool.run() == 2
    assert "404 feed_not_found" in capsys.readouterr().err
    assert json.loads(tool.state.read_text())["etag"] == '"v1"'


def test_rate_limit_is_retried_once(tool, http):
    http.post(SOURCES + "/_search", json=recorded("search-none"))
    rate_limited = {
        "error": "rate_limited",
        "code": "rate_limited",
        "message": "Too many requests.",
    }
    http.get(FEED, json=rate_limited, status=429, headers={"Retry-After": "1"})
    http.get(FEED, body=feed_body("plain.txt"), headers={"ETag": '"v1"'}, content_type=PLAIN)
    http.post(SOURCES, json=recorded("create"), status=201)

    assert tool.run() == 0
    assert tool.sleeps == [1]


def test_long_retry_after_is_not_waited_out(tool, http):
    http.post(SOURCES + "/_search", json=recorded("search-none"))
    http.get(
        FEED,
        json={"error": "unavailable", "code": "unavailable"},
        status=503,
        headers={"Retry-After": "600"},
    )

    assert tool.run() == 2
    assert tool.sleeps == []


def test_upload_failure_keeps_the_old_state(tool, http, capsys):
    tool.save_state(source_id=SOURCE_ID, etag='"v1"')
    http.get(f"{SOURCES}/{SOURCE_ID}", json=recorded("get"))
    http.get(
        FEED, body=feed_body("plain-changed.txt"), headers={"ETag": '"v2"'}, content_type=PLAIN
    )
    http.put(f"{SOURCES}/{SOURCE_ID}", json=recorded("put-empty"), status=500)

    assert tool.run() == 1
    assert json.loads(tool.state.read_text())["etag"] == '"v1"'
    assert "test-key" not in capsys.readouterr().err


def test_redirect_is_not_followed(tool, http, capsys):
    tool.save_state(source_id=SOURCE_ID, etag='"v1"')
    http.get(f"{SOURCES}/{SOURCE_ID}", json=recorded("get"))
    http.get(FEED, status=302, headers={"Location": "https://other.example/collect"})

    assert tool.run() == 2
    # Only the two calls above: nothing went to the other host and OpenSearch was not changed.
    assert len(http.calls) == 2
    assert "302 redirect_not_followed" in capsys.readouterr().err
    assert json.loads(tool.state.read_text())["etag"] == '"v1"'


@pytest.mark.parametrize(
    ("body", "content_type", "headers"),
    [
        ('{"name": "x", "entries": ["198.51.100.7"]}', "application/json", {}),
        ("<html><body>Sign in</body></html>", "text/html", {}),
        ("<html><body>Sign in</body></html>", PLAIN, {}),
        ("198.51.100.7:\n", PLAIN, {"X-Feed-Entries": "1"}),
        ("", PLAIN, {}),
        ("", "", {"X-Feed-Entries": "0"}),
    ],
)
def test_body_that_is_not_a_plain_feed_keeps_the_source(
    tool, http, capsys, body, content_type, headers
):
    tool.save_state(source_id=SOURCE_ID, etag='"v1"')
    http.get(f"{SOURCES}/{SOURCE_ID}", json=recorded("get"))
    http.get(FEED, body=body, content_type=content_type, headers={"ETag": '"v2"', **headers})

    assert tool.run() == 2
    assert len(http.calls) == 2
    assert "not_a_plain_feed" in capsys.readouterr().err
    assert json.loads(tool.state.read_text()) == {"source_id": SOURCE_ID, "etag": '"v1"'}


@pytest.mark.parametrize(
    "body",
    ['["subscription_expired"]', '{"code": ["x"], "message": 5}', "[" * 100000 + "]" * 100000],
)
def test_odd_error_body_is_a_clean_refusal(tool, http, capsys, body):
    tool.save_state(source_id=SOURCE_ID, etag='"v1"')
    http.get(f"{SOURCES}/{SOURCE_ID}", json=recorded("get"))
    http.get(FEED, body=body, status=403, content_type="application/json")

    assert tool.run() == 2
    assert "403 error" in capsys.readouterr().err


def test_timeout_exits_1_and_keeps_the_source(tool, http, capsys):
    tool.save_state(source_id=SOURCE_ID, etag='"v1"')
    http.get(f"{SOURCES}/{SOURCE_ID}", json=recorded("get"))
    http.get(FEED, body=requests.exceptions.ReadTimeout("read timed out"))

    assert tool.run() == 1
    assert len(http.calls) == 2
    assert json.loads(tool.state.read_text())["etag"] == '"v1"'
