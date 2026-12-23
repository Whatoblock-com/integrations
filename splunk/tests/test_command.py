"""The commands as splunkd runs them: chunked protocol in, chunked protocol out."""

import csv
import io
import json
import re
import time
from functools import partial
from unittest.mock import MagicMock

import pytest
from conftest import FakeAPI, answer, batch_of, recorded
from splunklib.binding import HTTPError

import whatoblock_api
import whatoblock_check
import whatoblock_command
import whatoblock_key

SEARCHINFO = {
    "app": "search",
    "args": ["field=src_ip"],
    "dispatch_dir": None,
    "earliest_time": "0",
    "latest_time": "0",
    "maxresultrows": 50000,
    "owner": "admin",
    "search": "search index%3Dfw | whatoblock field%3Dsrc_ip",
    "session_key": "session",
    "sid": "1765966200.1",
    "splunk_version": "10.6.2",
    "splunkd_uri": "https://127.0.0.1:8089",
    "username": "admin",
}
MALICIOUS = "malicious-198.51.100.10.json"
KNOWN = "known_service-198.51.100.53.json"
SUSPICIOUS = "suspicious-203.0.113.20.json"
NOT_SEEN = "not_seen-203.0.113.129.json"


def chunk(metadata, body=""):
    metadata, body = json.dumps(metadata).encode(), body.encode()
    return b"chunked 1.0,%d,%d\n" % (len(metadata), len(body)) + metadata + body


def read_chunks(raw):
    chunks = []
    while raw:
        header = re.match(rb"chunked 1.0,(\d+),(\d+)\n", raw)
        start = header.end()
        metadata_end = start + int(header.group(1))
        body_end = metadata_end + int(header.group(2))
        chunks.append((json.loads(raw[start:metadata_end]), raw[metadata_end:body_end].decode()))
        raw = raw[body_end:]
    return chunks


@pytest.fixture
def setup(monkeypatch, tmp_path):
    """Points the commands at a fake API, a key and a holds file in tmp_path."""

    def make(api, key="test-key"):
        monkeypatch.setattr(
            whatoblock_api,
            "Client",
            partial(whatoblock_api.Client, urlopen=api, sleep=lambda s: None),
        )

        def read(service):
            if isinstance(key, Exception):
                raise key
            return key

        monkeypatch.setattr(whatoblock_key, "read", read)
        holds = whatoblock_api.Holds(str(tmp_path / "holds.json"))
        monkeypatch.setattr(whatoblock_key, "holds", lambda: holds)
        return api

    return make


def run(tmp_path, command, *bodies, args=("field=src_ip",)):
    """Run a command over the given CSV chunks, return the output chunks."""
    searchinfo = dict(SEARCHINFO, dispatch_dir=str(tmp_path), args=list(args))
    stream = chunk({"action": "getinfo", "preview": False, "searchinfo": searchinfo})
    bodies = bodies or ("",)
    for i, body in enumerate(bodies):
        stream += chunk({"action": "execute", "finished": i == len(bodies) - 1}, body)
    out = io.BytesIO()
    command().process(["command.py"], io.BytesIO(stream), out)
    return read_chunks(out.getvalue())


def rows(body):
    return list(csv.DictReader(io.StringIO(body)))


def test_command_runs_on_the_search_head(tmp_path, setup):
    setup(FakeAPI())
    [(info, _), _] = run(tmp_path, whatoblock_command.WhatoblockCommand, "src_ip\r\n")
    # splunklib announces a streaming command that is not distributed as stateful.
    assert info["type"] == "stateful"


def test_events_get_verdicts_and_each_address_is_looked_up_once(tmp_path, setup):
    api = setup(FakeAPI(batch_of(MALICIOUS, KNOWN, SUSPICIOUS)))
    body = (
        "_raw,src_ip\r\n"
        "a,198.51.100.10\r\n"
        "b,198.51.100.53\r\n"
        "c,198.51.100.10\r\n"
        "d,203.0.113.20\r\n"
        "e,10.0.0.1:443\r\n"
        "f,\r\n"
        "g,10.0.0.1\r\n"
        "h,fe80::1%eth0\r\n"
    )
    [_, (_, out)] = run(tmp_path, whatoblock_command.WhatoblockCommand, body)

    assert api.sent(0) == ["198.51.100.10", "198.51.100.53", "203.0.113.20"]
    out = rows(out)
    assert [r["wtb_verdict"] for r in out] == [
        "malicious",
        "known_service",
        "malicious",
        "suspicious",
        "",
        "",
        "not_seen",
        "",
    ]
    assert [r["wtb_status"] for r in out] == [
        "ok",
        "ok",
        "ok",
        "ok",
        "invalid_ip",
        "",
        "ok",
        "invalid_ip",
    ]
    assert out[0]["wtb_score"] == "88"
    assert out[0]["wtb_reasons"] == "c2_server\nmalicious_behaviour\nscanning"
    assert out[0]["__mv_wtb_reasons"] == "$c2_server$;$malicious_behaviour$;$scanning$"
    assert out[3]["wtb_earlier_reasons"] == "c2_download\nmalicious_behaviour"
    assert out[1]["wtb_valid_until"] == ""
    assert out[6]["wtb_reasons"] == "not_globally_routable"


def test_private_and_documentation_addresses_need_no_request(tmp_path, setup, monkeypatch):
    # The real list, without the stand ins of conftest.
    monkeypatch.undo()
    api = setup(FakeAPI())
    addresses = [
        "10.1.2.3",
        "192.168.0.1",
        "192.0.2.1",
        "198.51.100.7",
        "2001:db8::1",
        "::1",
        "fd00::1",
        "100.64.0.1",
        "fec0::1",
        "100::1",
        "192.0.0.1",
        "64:ff9b::a00:1",
        "2002:a00:1::1",
        "2001:0:4136:e378:8000:63bf:f5ff:fffe",
        "::10.0.0.1",
    ]
    body = "src_ip\r\n" + "".join(a + "\r\n" for a in addresses)
    [_, (_, out)] = run(tmp_path, whatoblock_command.WhatoblockCommand, body)
    assert api.requests == []
    assert {(r["wtb_verdict"], r["wtb_reasons"], r["wtb_status"]) for r in rows(out)} == {
        ("not_seen", "not_globally_routable", "ok")
    }


def test_spellings_of_one_address_are_one_lookup(tmp_path, setup):
    api = setup(FakeAPI(batch_of(MALICIOUS)))
    body = "src_ip\r\n198.51.100.10\r\n::ffff:198.51.100.10\r\n ::FFFF:c633:640a \r\n"
    [_, (_, out)] = run(tmp_path, whatoblock_command.WhatoblockCommand, body)
    assert api.sent(0) == ["198.51.100.10"]
    assert [r["wtb_verdict"] for r in rows(out)] == ["malicious"] * 3


def test_ipv6_is_sent_in_canonical_form(tmp_path, setup):
    ipv6 = recorded("suspicious-2001-db8-4287--1.json")["body"]
    api = setup(FakeAPI(answer(200, {"results": [ipv6]})))
    body = "src_ip\r\n2001:DB8:4287:0::1\r\n"
    [_, (_, out)] = run(tmp_path, whatoblock_command.WhatoblockCommand, body)
    assert api.sent(0) == ["2001:db8:4287::1"]
    assert rows(out)[0]["wtb_verdict"] == "suspicious"


def test_later_chunks_reuse_answers_of_the_same_search(tmp_path, setup):
    api = setup(FakeAPI(batch_of(MALICIOUS), batch_of(NOT_SEEN)))
    first = "src_ip\r\n198.51.100.10\r\n"
    second = "src_ip\r\n198.51.100.10\r\n203.0.113.129\r\n"
    [_, _, (_, out2)] = run(tmp_path, whatoblock_command.WhatoblockCommand, first, second)
    assert len(api.requests) == 2
    assert api.sent(1) == ["203.0.113.129"]
    assert [r["wtb_verdict"] for r in rows(out2)] == ["malicious", "not_seen"]


def test_failed_lookup_gives_no_verdict_and_a_warning(tmp_path, setup):
    api = setup(FakeAPI("error-401.json"))
    first = "src_ip\r\n198.51.100.10\r\n"
    second = "src_ip\r\n198.51.100.53\r\n10.0.0.1\r\n"
    [_, (meta1, out1), (_, out2)] = run(
        tmp_path, whatoblock_command.WhatoblockCommand, first, second
    )
    out = rows(out1) + rows(out2)
    assert [r["wtb_verdict"] for r in out] == ["", "", "not_seen"]
    assert [r["wtb_status"] for r in out] == ["failed 401 unauthorized"] * 2 + ["ok"]
    assert len(api.requests) == 1
    [warning] = meta1["inspector"]["messages"]
    assert warning[0] == "WARN"
    assert "401 unauthorized" in warning[1]
    assert "test-key" not in warning[1]


def test_refused_key_is_not_sent_again_by_the_next_search(tmp_path, setup):
    api = setup(FakeAPI("error-401.json"))
    run(tmp_path, whatoblock_command.WhatoblockCommand, "src_ip\r\n198.51.100.10\r\n")
    [_, (meta, out)] = run(
        tmp_path, whatoblock_command.WhatoblockCommand, "src_ip\r\n198.51.100.53\r\n"
    )
    assert len(api.requests) == 1
    assert rows(out)[0]["wtb_status"] == "failed 401 unauthorized"
    assert "no request until" in meta["inspector"]["messages"][0][1]


def test_refused_entries_have_no_verdict(tmp_path, setup):
    setup(FakeAPI("batch-refused-entries.json"))
    body = "src_ip\r\n198.51.100.40\r\n203.0.113.129\r\n198.51.100.7\r\n"
    [_, (meta, out)] = run(tmp_path, whatoblock_command.WhatoblockCommand, body)
    assert [(r["wtb_verdict"], r["wtb_status"]) for r in rows(out)] == [
        ("suspicious", "ok"),
        ("", "quota_exhausted"),
        ("", "unavailable"),
    ]
    [warning] = meta["inspector"]["messages"]
    assert "could not check 2 addresses (1 quota_exhausted, 1 unavailable)" in warning[1]


def test_malformed_entry_has_no_verdict(tmp_path, setup):
    broken = dict(recorded(MALICIOUS)["body"], score="88")
    setup(FakeAPI(answer(200, {"results": [broken, recorded(KNOWN)["body"]]})))
    body = "src_ip\r\n198.51.100.10\r\n198.51.100.53\r\n"
    [_, (_, out)] = run(tmp_path, whatoblock_command.WhatoblockCommand, body)
    assert [(r["wtb_verdict"], r["wtb_status"]) for r in rows(out)] == [
        ("", "bad_response"),
        ("known_service", "ok"),
    ]


def test_address_missing_from_the_answer_is_not_answered(tmp_path, setup):
    setup(FakeAPI(answer(200, {"results": [recorded(KNOWN)["body"]]})))
    body = "src_ip\r\n198.51.100.53\r\n198.51.100.99\r\n"
    [_, (_, out)] = run(tmp_path, whatoblock_command.WhatoblockCommand, body)
    assert [r["wtb_status"] for r in rows(out)] == ["ok", "not_answered"]


def test_missing_key_sends_nothing(tmp_path, setup):
    api = setup(FakeAPI(), key=whatoblock_key.MissingKey("cannot read the API key (HTTP 404)."))
    body = "src_ip\r\n198.51.100.10\r\n10.0.0.1\r\n"
    [_, (meta, out)] = run(tmp_path, whatoblock_command.WhatoblockCommand, body)
    assert api.requests == []
    assert [r["wtb_status"] for r in rows(out)] == ["failed no_api_key", "ok"]
    warning = meta["inspector"]["messages"][0][1]
    assert "HTTP 404" in warning and ".)" not in warning


def test_batch_size_option(tmp_path, setup):
    api = setup(FakeAPI(batch_of(MALICIOUS), batch_of(KNOWN)))
    body = "src_ip\r\n198.51.100.10\r\n198.51.100.53\r\n"
    run(
        tmp_path,
        whatoblock_command.WhatoblockCommand,
        body,
        args=("field=src_ip", "batch_size=1"),
    )
    assert [api.sent(0), api.sent(1)] == [["198.51.100.10"], ["198.51.100.53"]]


def test_thousands_of_events_take_few_requests(tmp_path, setup):
    addresses = [f"198.51.100.{i}" for i in range(1, 251)]
    addresses += [f"203.0.113.{i}" for i in range(1, 51)]
    template = recorded(NOT_SEEN)["body"]
    answers = [
        answer(200, {"results": [dict(template, ip=a) for a in addresses[i : i + 50]]})
        for i in range(0, 300, 50)
    ]
    api = setup(FakeAPI(*answers))
    events = [addresses[i % 300] for i in range(3000)] + ["10.0.0.1"] * 500
    chunks = [
        "src_ip\r\n" + "".join(e + "\r\n" for e in events[i : i + 1000])
        for i in range(0, 3500, 1000)
    ]
    started = time.monotonic()
    out = run(tmp_path, whatoblock_command.WhatoblockCommand, *chunks)
    elapsed = time.monotonic() - started
    results = [r for _, body in out[1:] for r in rows(body)]
    assert len(results) == 3500
    assert len(api.requests) == 6
    assert all(len(json.loads(r.data)["ips"]) == 50 for r in api.requests)
    assert {r["wtb_verdict"] for r in results} == {"not_seen"}
    assert elapsed < 20


def test_api_key_is_read_from_storage_passwords():
    service = MagicMock()
    stored = {"entry": [{"content": {"clear_password": "the-key\n"}}]}
    service.get.return_value.body = io.BytesIO(json.dumps(stored).encode())
    assert whatoblock_key.read(service) == "the-key"
    service.get.assert_called_once_with(
        "storage/passwords/whatoblock:api_key:",
        owner="nobody",
        app="TA-whatoblock",
        output_mode="json",
    )


@pytest.mark.parametrize(
    "status, text", [(404, "it is not stored"), (403, "list_storage_passwords"), (500, "HTTP 500")]
)
def test_unreadable_api_key_is_a_failure(status, text):
    service = MagicMock()
    response = MagicMock(status=status, reason="Refused", headers=[])
    response.body.read.return_value = b""
    service.get.side_effect = HTTPError(response)
    with pytest.raises(whatoblock_key.MissingKey, match=text):
        whatoblock_key.read(service)


@pytest.mark.parametrize("stored", ["key with space", "\u201ckey\u201d", "", None, 5])
def test_stored_key_with_wrong_characters_is_refused(stored):
    service = MagicMock()
    body = {"entry": [{"content": {"clear_password": stored}}]}
    service.get.return_value.body = io.BytesIO(json.dumps(body).encode())
    with pytest.raises(whatoblock_key.MissingKey):
        whatoblock_key.read(service)


def test_check_shows_the_allowance(tmp_path, setup):
    headers = {
        "X-RateLimit-Limit": "25",
        "X-RateLimit-Remaining": "20",
        "X-RateLimit-Reset": "1766448000",
    }
    api = setup(FakeAPI(answer(200, b"", **headers)))
    [_, (_, out)] = run(tmp_path, whatoblock_check.WhatoblockCheckCommand, args=())
    [row] = rows(out)
    assert row["wtb_status"] == "ok"
    assert (row["wtb_allowance"], row["wtb_allowance_left"]) == ("25", "20")
    assert row["wtb_allowance_reset"] == "2025-12-23T00:00:00Z"
    assert api.requests[0].get_method() == "HEAD"


def test_check_with_a_wrong_key(tmp_path, setup):
    setup(FakeAPI(answer(401, b"")))
    [_, (_, out)] = run(tmp_path, whatoblock_check.WhatoblockCheckCommand, args=())
    [row] = rows(out)
    assert row["wtb_status"] == "failed 401 unauthorized"
    assert row["wtb_message"].startswith("The API refused the key.")
    # The next check with the same key sends nothing and says so.
    [_, (_, out)] = run(tmp_path, whatoblock_check.WhatoblockCheckCommand, args=())
    assert "No request was sent" in rows(out)[0]["wtb_message"]


def test_missing_key_messages_end_with_a_period():
    service = MagicMock()
    response = MagicMock(status=404, reason="Not Found", headers=[])
    response.body.read.return_value = b""
    service.get.side_effect = HTTPError(response)
    with pytest.raises(whatoblock_key.MissingKey) as missing:
        whatoblock_key.read(service)
    assert str(missing.value).endswith("README.")


def test_check_without_a_key(tmp_path, setup):
    api = setup(FakeAPI(), key=whatoblock_key.MissingKey("cannot read the API key (HTTP 404)"))
    [_, (_, out)] = run(tmp_path, whatoblock_check.WhatoblockCheckCommand, args=())
    assert rows(out)[0]["wtb_status"] == "failed no_api_key"
    assert api.requests == []


def test_version_comes_from_app_conf():
    import configparser
    import os

    conf = configparser.ConfigParser(interpolation=None)
    conf.read(os.path.join(whatoblock_key.APP_DIR, "default", "app.conf"))
    assert whatoblock_key.VERSION == conf.get("launcher", "version") == conf.get("id", "version")


def test_build_keeps_every_splunklib_module_the_commands_load():
    import os
    import sys

    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "splunklib-keep.txt"), encoding="utf-8") as f:
        keep = {line.strip() for line in f if line.strip() and not line.startswith("#")}
    loaded = {m for m in sys.modules if m == "splunklib" or m.startswith("splunklib.")}
    assert "splunklib.searchcommands" in loaded and "splunklib.binding" in loaded
    needed = set()
    for name in loaded:
        parts = name.split(".")
        if len(parts) == 1:
            needed.add("__init__.py")
        else:
            package = os.path.join(os.path.dirname(sys.modules["splunklib"].__file__), parts[1])
            needed.add(parts[1] if os.path.isdir(package) else parts[1] + ".py")
    assert needed <= keep, needed - keep
