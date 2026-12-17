"""The command as splunkd runs it: chunked protocol in, chunked protocol out."""

import csv
import io
import json
import re
from functools import partial
from unittest.mock import MagicMock

import pytest
from conftest import FakeAPI, batch_of
from splunklib.binding import HTTPError

import whatoblock_api
import whatoblock_command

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


def run(tmp_path, monkeypatch, api, *bodies):
    """Run the command over the given CSV chunks, return the output chunks."""
    monkeypatch.setattr(
        whatoblock_command.whatoblock_api,
        "Client",
        partial(whatoblock_api.Client, urlopen=api, sleep=lambda s: None),
    )
    monkeypatch.setattr(whatoblock_command.WhatoblockCommand, "_api_key", lambda self: "test-key")
    searchinfo = dict(SEARCHINFO, dispatch_dir=str(tmp_path))
    stream = chunk({"action": "getinfo", "preview": False, "searchinfo": searchinfo})
    for i, body in enumerate(bodies):
        stream += chunk({"action": "execute", "finished": i == len(bodies) - 1}, body)
    out = io.BytesIO()
    whatoblock_command.WhatoblockCommand().process(
        ["whatoblock_command.py"], io.BytesIO(stream), out
    )
    return read_chunks(out.getvalue())


def rows(body):
    return list(csv.DictReader(io.StringIO(body)))


def test_command_runs_on_the_search_head(tmp_path, monkeypatch):
    # splunklib announces a streaming command that is not distributed as stateful.
    [(info, _), _] = run(tmp_path, monkeypatch, FakeAPI(), "src_ip\r\n")
    assert info["type"] == "stateful"


def test_events_get_verdicts_and_each_address_is_looked_up_once(tmp_path, monkeypatch):
    api = FakeAPI(
        batch_of(
            "malicious-222.140.182.96.json",
            "known_service-1.1.1.1.json",
            "suspicious-136.158.30.165.json",
        )
    )
    body = (
        "_raw,src_ip\r\n"
        "a,222.140.182.96\r\n"
        "b,1.1.1.1\r\n"
        "c,222.140.182.96\r\n"
        "d,136.158.30.165\r\n"
        "e,10.0.0.1:443\r\n"
        "f,\r\n"
    )
    [_, (_, out)] = run(tmp_path, monkeypatch, api, body)

    assert api.sent(0) == ["222.140.182.96", "1.1.1.1", "136.158.30.165"]
    out = rows(out)
    assert [r["wtb_verdict"] for r in out] == [
        "malicious",
        "known_service",
        "malicious",
        "suspicious",
        "",
        "",
    ]
    assert [r["wtb_status"] for r in out] == ["ok", "ok", "ok", "ok", "invalid_ip", ""]
    assert out[0]["wtb_score"] == "88"
    assert out[0]["wtb_reasons"] == "c2_server\nmalicious_behaviour\nscanning"
    assert out[0]["__mv_wtb_reasons"] == "$c2_server$;$malicious_behaviour$;$scanning$"
    assert out[3]["wtb_earlier_reasons"] == "c2_download\nmalicious_behaviour"
    assert out[1]["wtb_valid_until"] == ""


def test_later_chunks_reuse_answers_of_the_same_search(tmp_path, monkeypatch):
    api = FakeAPI(batch_of("malicious-222.140.182.96.json"), batch_of("not_seen-193.0.14.129.json"))
    first = "src_ip\r\n222.140.182.96\r\n"
    second = "src_ip\r\n222.140.182.96\r\n193.0.14.129\r\n"
    [_, (_, out1), (_, out2)] = run(tmp_path, monkeypatch, api, first, second)
    assert api.sent(1) == ["193.0.14.129"]
    assert [r["wtb_verdict"] for r in rows(out2)] == ["malicious", "not_seen"]


def test_failed_lookup_gives_no_verdict_and_a_warning(tmp_path, monkeypatch):
    api = FakeAPI("error-401.json")
    first = "src_ip\r\n222.140.182.96\r\n"
    second = "src_ip\r\n1.1.1.1\r\n"
    [_, (meta1, out1), (_, out2)] = run(tmp_path, monkeypatch, api, first, second)
    assert [r["wtb_verdict"] for r in rows(out1) + rows(out2)] == ["", ""]
    assert [r["wtb_status"] for r in rows(out1) + rows(out2)] == ["failed 401 unauthorized"] * 2
    assert len(api.requests) == 1
    [warning] = meta1["inspector"]["messages"]
    assert warning[0] == "WARN"
    assert "401 unauthorized" in warning[1]


def test_refused_entries_have_no_verdict(tmp_path, monkeypatch):
    api = FakeAPI("batch-refused-entries.json")
    body = "src_ip\r\n103.174.28.80\r\n193.0.14.129\r\n10.1.2.3\r\n198.51.100.7\r\n"
    [_, (meta, out)] = run(tmp_path, monkeypatch, api, body)
    assert [(r["wtb_verdict"], r["wtb_status"]) for r in rows(out)] == [
        ("suspicious", "ok"),
        ("", "quota_exhausted"),
        ("not_seen", "ok"),
        ("", "unavailable"),
    ]
    [warning] = meta["inspector"]["messages"]
    assert "could not check 2 addresses" in warning[1]


def test_api_key_is_read_from_storage_passwords():
    command = whatoblock_command.WhatoblockCommand()
    command._service = MagicMock()
    answer = {"entry": [{"content": {"clear_password": "the-key\n"}}]}
    command._service.get.return_value.body = io.BytesIO(json.dumps(answer).encode())
    assert command._api_key() == "the-key"
    command._service.get.assert_called_once_with(
        "storage/passwords/whatoblock:api_key:",
        owner="nobody",
        app="TA-whatoblock",
        output_mode="json",
    )


def test_unreadable_api_key_is_a_failure():
    command = whatoblock_command.WhatoblockCommand()
    command._service = MagicMock()
    response = MagicMock(status=403, reason="Forbidden", headers=[])
    response.body.read.return_value = b""
    command._service.get.side_effect = HTTPError(response)
    with pytest.raises(whatoblock_command.MissingKey, match="HTTP 403"):
        command._api_key()
