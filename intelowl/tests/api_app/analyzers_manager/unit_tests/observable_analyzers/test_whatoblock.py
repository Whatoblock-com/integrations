# Copyright 2026 whatoblock.com
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Unit tests for the Whatoblock observable analyzer."""

import json
from unittest.mock import patch

import requests
from django.test import override_settings

from api_app.analyzers_manager.classes import ObservableAnalyzer
from api_app.analyzers_manager.exceptions import (
    AnalyzerConfigurationException,
    AnalyzerRunException,
)
from api_app.analyzers_manager.observable_analyzers.whatoblock import Whatoblock
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)
from tests.mock_utils import MockUpResponse

# Shapes copied from live answers of https://api.whatoblock.com/v1/ip/<ip> (2026-12-17),
# with documentation addresses and networks in place of the real ones, the longer
# lists cut to one entry and the malicious valid_until moved ahead.
MALICIOUS = {
    "ip": "198.51.100.8",
    "seen": True,
    "verdict": "malicious",
    "score": 83,
    "reasons": ["c2_server", "c2_download", "malicious_behaviour", "scanning"],
    "earlier_reasons": [],
    "spoofable": False,
    "shared_exit": False,
    "window": {"hours": 744, "from": "2026-11-16T10:00:00Z", "to": "2026-12-17T10:00:00Z", "basis": "cti"},
    "first_seen": "2026-12-02T18:00:00Z",
    "last_seen": "2026-12-07T12:00:00Z",
    "valid_until": "2099-01-01T19:00:00Z",
    "observations": {
        "scanner": {"tcp": 4, "udp": 0},
        "heartbeat": 0,
        "c2_client": 2,
        "c2_server": 1,
        "active_hours": 2,
    },
    "known_scanner": False,
    "ai_crawler": False,
    "web_crawler": False,
    "country": "KZ",
    "asn": {"number": 64497, "name": "Example Network 2"},
    "hostname": "host-2.example.net",
    "usage": {"type": "isp", "confidence": "high"},
    "known_networks": [],
    "vpn": None,
    "known_bots": [],
    "c2": {
        "role": "both",
        "downloads_from": ["203.0.113.81", "198.51.100.8"],
        "botnet_ids": ["c0f66cdd-2bff-508f-8185-1c3ecf5fe040"],
        "botnet_ids_total": 1,
        "samples": [
            {
                "sha256": "4293c1d8574dc87c58360d6bac3daa182f64f7785c9d41da5e0741d2b1817fc7",
                "md5": "59ce0baba11893f90527fc951ac69912",
                "sha1": None,
                "c2_ip": "203.0.113.81",
                "botnet_id": "c0f66cdd-2bff-508f-8185-1c3ecf5fe040",
                "events": 2,
                "last_seen": "2026-12-06T01:00:00Z",
            }
        ],
    },
    "ports": [{"port": 23, "transport": "tcp", "events": 4, "last_seen": "2026-12-07T12:00:00Z"}],
    "cves": [],
    "tags": [
        {
            "name": "busybox_dropper",
            "intent": "malicious",
            "category": "malware",
            "events": 2,
            "last_seen": "2026-12-07T12:00:00Z",
        }
    ],
    "sent": {
        "paths": [],
        "user_agents": [],
        "usernames": [{"value": "root", "events": 2, "last_seen": "2026-12-07T12:00:00Z"}],
        "commands": [],
    },
    "fingerprints": {"ja4": [], "hassh": []},
    "protocols": [{"name": "telnet", "events": 4, "last_seen": "2026-12-07T12:00:00Z"}],
    "scanner_projects": [],
    "oast_callback": [],
    "targets": {
        "countries": [{"country": "ES", "events": 2}],
        "industries": [{"industry": "iot", "events": 1}],
    },
    "evidence_url": "https://whatoblock.com/tcp-udp-scanner/ip?q=198.51.100.8",
    "as_of": {
        "lookup_snapshot": "2026-12-17T10:00:00Z",
        "feed_generation": {"snapshot_at": "2026-12-17T10:00:00Z", "sequence": 2112},
    },
    "counted": True,
    "in_your_feeds": [],
    "feeds_unavailable": [],
}
# A Tor exit that was malicious earlier: the reasons that made it so moved to earlier_reasons.
SUSPICIOUS_TOR = dict(
    MALICIOUS,
    ip="198.51.100.64",
    verdict="suspicious",
    score=52,
    reasons=["malicious_earlier", "scanning", "tor_exit"],
    earlier_reasons=["c2_download", "malicious_behaviour"],
    shared_exit=True,
    valid_until="2026-12-08T04:00:00Z",
    country="US",
    asn={"number": 64500, "name": "Example Network 5"},
    hostname=None,
    c2={
        "role": "client",
        "downloads_from": ["203.0.113.70"],
        "botnet_ids": ["0874b44b-0fce-5c1f-ae93-035ebba4b2a7"],
        "botnet_ids_total": 1,
        "samples": [],
    },
    evidence_url="https://whatoblock.com/tcp-udp-scanner/ip?q=198.51.100.64",
)
KNOWN_SERVICE = dict(
    MALICIOUS,
    ip="203.0.113.53",
    verdict="known_service",
    score=0,
    reasons=["scanning_udp", "spoofable_only", "allowlisted"],
    spoofable=True,
    valid_until=None,
    country="AU",
    asn={"number": 64496, "name": "Example Resolver"},
    hostname="resolver.example.net",
    known_networks=[{"kind": "allowlist", "provider": "example_dns", "label": "Example DNS"}],
    c2=None,
    evidence_url="https://whatoblock.com/tcp-udp-scanner/ip?q=203.0.113.53",
)
# IPv6 answers have no evidence page.
NOT_SEEN_IPV6 = dict(
    MALICIOUS,
    ip="2001:db8::1",
    seen=False,
    verdict="not_seen",
    score=0,
    reasons=[],
    first_seen=None,
    last_seen=None,
    valid_until=None,
    country=None,
    asn=None,
    hostname=None,
    c2=None,
    evidence_url=None,
    prefix64={"prefix": "2001:db8::/64", "seen": 0, "verdicts": {}},
)
QUOTA_EXHAUSTED = {
    "error": "quota_exhausted",
    "code": "quota_exhausted",
    "message": "The lookup allowance is used up. It resets at 2026-12-18T00:00:00Z.",
}
RATE_LIMITED = {"error": "rate_limited", "code": "rate_limited", "message": "Too many requests."}
UNAUTHORIZED = {"error": "unauthorized", "code": "unauthorized", "message": "A valid API key is required."}
UNAVAILABLE = {
    "error": "unavailable",
    "code": "unavailable",
    "message": "The service is busy. Try again soon.",
}


class _Answer(MockUpResponse):
    """A streamed answer: the analyzer reads the body in chunks inside a with block."""

    def __init__(self, json_data=None, status_code=200, headers=None, body=None, error=None):
        super().__init__(json_data, status_code, headers=headers or {})
        self.body = json.dumps(json_data).encode() if body is None else body
        self.error = error

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def iter_content(self, chunk_size=1):
        for start in range(0, len(self.body), chunk_size):
            yield self.body[start : start + chunk_size]
        if self.error:
            raise self.error


class WhatoblockTestCase(BaseAnalyzerTest):
    analyzer_class = Whatoblock

    @staticmethod
    def get_mocked_response():
        return patch("requests.get", return_value=_Answer(MALICIOUS))

    @classmethod
    def get_extra_config(cls) -> dict:
        return {"_api_key_name": "dummy_key"}

    # The requests go to a public resolver address, since documentation addresses are never sent. The
    # recorded answers keep documentation addresses.
    @staticmethod
    def _analyzer(observable_name="8.8.8.8", api_key="dummy_key"):
        analyzer = Whatoblock(config={})
        analyzer.observable_name = observable_name
        analyzer._api_key_name = api_key
        return analyzer

    # --- request ----------------------------------------------------------

    @patch("requests.get", return_value=_Answer(MALICIOUS))
    def test_the_key_is_sent_in_a_header_and_redirects_are_not_followed(self, mock_get):
        self.assertEqual(self._analyzer().run(), MALICIOUS)
        self.assertEqual(mock_get.call_count, 1)
        args, kwargs = mock_get.call_args
        self.assertEqual(args[0], "https://api.whatoblock.com/v1/ip/8.8.8.8")
        self.assertEqual(kwargs["headers"]["X-API-Key"], "dummy_key")
        self.assertFalse(kwargs["allow_redirects"])
        self.assertGreaterEqual(kwargs["timeout"][1], 20)

    @patch("requests.get", return_value=_Answer(NOT_SEEN_IPV6))
    def test_addresses_are_sent_in_canonical_form(self, mock_get):
        for value, sent in (
            # ORCHIDv2 (2001:20::/28) holds no real host, and the API treats it as routable.
            (" 2001:20:0:0:0:0:0:abcd ", "2001:20::abcd"),
            ("2001:20::ABCD", "2001:20::abcd"),
            # IPv4 mapped, NAT64, 6to4 and Teredo forms are sent as the IPv4 address they hold.
            ("::ffff:8.8.8.8", "8.8.8.8"),
            ("64:ff9b::808:808", "8.8.8.8"),
            ("2002:808:808::1", "8.8.8.8"),
            # Teredo with the documentation address 192.0.2.1 as its server.
            ("2001:0:c000:201:8000:63bf:f7f7:f7f7", "8.8.8.8"),
            # Routable special blocks: the 6to4 relay anycast, PCP anycast, AMT and ORCHIDv2.
            ("192.88.99.1", "192.88.99.1"),
            ("192.0.0.9", "192.0.0.9"),
            ("2001:3::1", "2001:3::1"),
            ("2001:20::1", "2001:20::1"),
        ):
            self._analyzer(value).run()
            self.assertEqual(mock_get.call_args.args[0], "https://api.whatoblock.com/v1/ip/" + sent)

    @patch("requests.get")
    def test_what_is_not_a_single_public_address_is_never_sent(self, mock_get):
        for value in ("999.1.1.1", "198.51.100.0/24", "fe80::1%eth0", "", "example.com"):
            with self.assertRaisesRegex(AnalyzerRunException, "Not a single IP address"):
                self._analyzer(value).run()
        for value in (
            "10.0.0.1",
            "127.0.0.1",
            "100.64.0.1",
            "169.254.1.1",
            "192.0.0.8",
            "192.0.2.1",
            "198.18.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "ff02::1",
            "fd00::1",
            "fe80::1",
            "2001:db8::1",
            "3fff::1",
            "2001:2::1",
            "2001:10::1",
            "4000::1",
            "64:ff9b:1::808:808",
            # IPv4 compatible and IPv4 translated forms are never routable.
            "::8.8.8.8",
            "::ffff:0:808:808",
            # A private or loopback address inside IPv4 mapped, NAT64, 6to4 and Teredo forms.
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b::7f00:1",
            "2002:a00:1::1",
            "2002:7f00:1::1",
            "2001:0:c000:201:8000:63bf:f5ff:fffe",
        ):
            with self.assertRaisesRegex(AnalyzerRunException, "nothing was sent"):
                self._analyzer(value).run()
        mock_get.assert_not_called()

    @patch("requests.get")
    def test_a_missing_or_malformed_key_sends_nothing(self, mock_get):
        for key in (None, "", "   ", "two words", "k\u00e9y", "x" * 257):
            with self.assertRaises(AnalyzerConfigurationException):
                self._analyzer(api_key=key).run()
        mock_get.assert_not_called()

    # --- answers ----------------------------------------------------------

    @patch("requests.get", return_value=_Answer(None, body=b'{"ip": "198.51.100.8", "verdict": "mal'))
    def test_a_truncated_answer_fails(self, mock_get):
        with self.assertRaisesRegex(AnalyzerRunException, "not a JSON object"):
            self._analyzer().run()

    @patch("requests.get", return_value=_Answer(None, body=b"[" * 100000))
    def test_a_deeply_nested_answer_fails(self, mock_get):
        with self.assertRaisesRegex(AnalyzerRunException, "not a JSON object"):
            self._analyzer().run()

    @patch("requests.get", return_value=_Answer(None, body=b"<html>busy</html>"))
    def test_an_answer_that_is_not_json_fails(self, mock_get):
        with self.assertRaisesRegex(AnalyzerRunException, "not a JSON object"):
            self._analyzer().run()

    @patch(
        "requests.get",
        return_value=_Answer(dict(MALICIOUS, verdict="bad", score="83", reasons=None, asn={"number": "x"})),
    )
    def test_wrong_field_types_are_named(self, mock_get):
        with self.assertRaisesRegex(AnalyzerRunException, "verdict, score, reasons, asn"):
            self._analyzer().run()

    @patch("requests.get", return_value=_Answer(dict(MALICIOUS, evidence_url="https://example.com/x")))
    def test_an_evidence_link_to_another_host_fails(self, mock_get):
        with self.assertRaisesRegex(AnalyzerRunException, "evidence_url"):
            self._analyzer().run()

    @patch("requests.get", return_value=_Answer(None, body=b" " * (2 * 1024 * 1024 + 1)))
    def test_a_huge_body_is_not_read(self, mock_get):
        with self.assertRaisesRegex(AnalyzerRunException, "over 2 MiB"):
            self._analyzer().run()

    @patch(
        "requests.get",
        return_value=_Answer(None, body=b'{"ip":', error=requests.exceptions.ChunkedEncodingError()),
    )
    def test_an_answer_that_breaks_off_fails(self, mock_get):
        with self.assertRaisesRegex(AnalyzerRunException, "broke off"):
            self._analyzer().run()

    @patch("api_app.analyzers_manager.observable_analyzers.whatoblock.BUDGET", -1)
    @patch("requests.get", return_value=_Answer(MALICIOUS))
    def test_a_body_that_takes_too_long_fails(self, mock_get):
        with self.assertRaisesRegex(AnalyzerRunException, "whole answer within"):
            self._analyzer().run()

    @patch("requests.get", side_effect=requests.exceptions.ReadTimeout())
    def test_a_timeout_fails_without_retry(self, mock_get):
        with self.assertRaisesRegex(AnalyzerRunException, "did not answer"):
            self._analyzer().run()
        self.assertEqual(mock_get.call_count, 1)

    # --- errors and retries -----------------------------------------------

    @patch("time.sleep")
    @patch("requests.get", return_value=_Answer(None, 302, {"Location": "https://example.com/"}, b""))
    def test_a_redirect_is_an_error(self, mock_get, mock_sleep):
        with self.assertRaisesRegex(AnalyzerRunException, "HTTP 302, a redirect"):
            self._analyzer().run()
        self.assertEqual(mock_get.call_count, 1)

    @patch("time.sleep")
    @patch("requests.get", return_value=_Answer(UNAUTHORIZED, 401))
    def test_a_refused_key_is_not_retried(self, mock_get, mock_sleep):
        with self.assertRaisesRegex(AnalyzerRunException, "HTTP 401 unauthorized.*block the client address"):
            self._analyzer(api_key="refused_key").run()
        self.assertEqual(mock_get.call_count, 1)
        mock_sleep.assert_not_called()

    @patch("time.sleep")
    @patch("requests.get", return_value=_Answer({"error": "forbidden", "code": "forbidden"}, 403))
    def test_a_forbidden_account_is_not_retried(self, mock_get, mock_sleep):
        with self.assertRaisesRegex(AnalyzerRunException, "HTTP 403 forbidden"):
            self._analyzer().run()
        self.assertEqual(mock_get.call_count, 1)

    @patch("time.sleep")
    @patch("requests.get", return_value=_Answer(QUOTA_EXHAUSTED, 429, {"Retry-After": "2"}))
    def test_a_used_up_allowance_is_not_retried(self, mock_get, mock_sleep):
        with self.assertRaisesRegex(requests.HTTPError, "quota_exhausted.*resets at") as raised:
            self._analyzer().run()
        self.assertEqual(raised.exception.response.status_code, 429)
        self.assertEqual(mock_get.call_count, 1)
        mock_sleep.assert_not_called()

    @patch("time.sleep")
    @patch(
        "requests.get",
        side_effect=[_Answer(RATE_LIMITED, 429, {"Retry-After": "1"}), _Answer(MALICIOUS)],
    )
    def test_a_rate_limit_waits_retry_after_once(self, mock_get, mock_sleep):
        self.assertEqual(self._analyzer().run()["verdict"], "malicious")
        self.assertEqual(mock_get.call_count, 2)
        mock_sleep.assert_called_once_with(1)

    @patch("time.sleep")
    def test_every_attempt_of_a_lookup_carries_the_same_idempotency_key(self, mock_sleep):
        keys = []
        for _ in range(2):
            answers = [_Answer(UNAVAILABLE, 503, {"Retry-After": "2"}), _Answer(MALICIOUS)]
            with patch("requests.get", side_effect=answers) as mock_get:
                self._analyzer().run()
            sent = [call.kwargs["headers"]["Idempotency-Key"] for call in mock_get.call_args_list]
            self.assertEqual(len(sent), 2)
            self.assertEqual(sent[0], sent[1])
            self.assertRegex(sent[0], r"^[A-Za-z0-9._:-]{1,128}$")
            keys.append(sent[0])
        # Another lookup never reuses the key.
        self.assertNotEqual(keys[0], keys[1])

    @patch("time.sleep")
    @patch("requests.get", return_value=_Answer(RATE_LIMITED, 429, {"Retry-After": "3600"}))
    def test_a_long_rate_limit_is_not_waited_for(self, mock_get, mock_sleep):
        with self.assertRaises(requests.HTTPError):
            self._analyzer().run()
        self.assertEqual(mock_get.call_count, 1)
        mock_sleep.assert_not_called()

    @patch("time.sleep")
    @patch("requests.get", side_effect=lambda *a, **k: _Answer(RATE_LIMITED, 429))
    def test_retries_are_bounded(self, mock_get, mock_sleep):
        with self.assertRaisesRegex(requests.HTTPError, "rate_limited"):
            self._analyzer().run()
        self.assertEqual(mock_get.call_count, 3)

    @patch("time.sleep")
    @patch(
        "requests.get",
        side_effect=[_Answer(UNAVAILABLE, 503, {"Retry-After": "2"}), _Answer(SUSPICIOUS_TOR)],
    )
    def test_a_busy_service_is_retried_after_retry_after(self, mock_get, mock_sleep):
        self.assertEqual(self._analyzer().run()["verdict"], "suspicious")
        mock_sleep.assert_called_once_with(2)

    @patch("time.sleep")
    def test_a_5xx_without_retry_after_is_not_retried(self, mock_sleep):
        for status, body in ((503, UNAVAILABLE), (502, None), (504, None)):
            answer = _Answer(body, status, body=None if body else b"<html>Bad gateway</html>")
            with patch("requests.get", return_value=answer) as mock_get:
                with self.assertRaisesRegex(AnalyzerRunException, f"HTTP {status}"):
                    self._analyzer().run()
                self.assertEqual(mock_get.call_count, 1)
        mock_sleep.assert_not_called()

    # --- data model -------------------------------------------------------

    class _Report:
        def __init__(self, report):
            self.report = report

    class _DataModel:
        def __init__(self):
            self.evaluation = None
            self.reliability = 5
            self.tags = None
            self.asn = None
            self.org_name = None
            self.country_code = None
            self.external_references = []
            self.related_threats = []
            self.additional_info = {}

    def _creates(self, report):
        analyzer = self._analyzer(report["ip"])
        analyzer.report = self._Report(report)
        with patch.object(ObservableAnalyzer, "_do_create_data_model", lambda *a, **k: True):
            return analyzer._do_create_data_model()

    def _mapped(self, report):
        analyzer = self._analyzer(report["ip"])
        analyzer.report = self._Report(report)
        data_model = self._DataModel()
        with patch.object(ObservableAnalyzer, "_update_data_model", lambda *a, **k: None):
            analyzer._update_data_model(data_model)
        return data_model

    def test_malicious_is_evaluated_malicious_with_its_score_as_reliability(self):
        self.assertTrue(self._creates(MALICIOUS))
        dm = self._mapped(MALICIOUS)
        self.assertEqual((dm.evaluation, dm.reliability), ("malicious", 8))
        self.assertEqual(dm.tags, ["scanner", "malware"])
        self.assertEqual((dm.asn, dm.org_name, dm.country_code), (64497, "Example Network 2", "KZ"))
        self.assertEqual(dm.external_references, ["https://whatoblock.com/tcp-udp-scanner/ip?q=198.51.100.8"])
        # Its own address is not a related threat.
        self.assertEqual(
            dm.related_threats,
            ["203.0.113.81", "4293c1d8574dc87c58360d6bac3daa182f64f7785c9d41da5e0741d2b1817fc7"],
        )
        info = dm.additional_info
        self.assertEqual((info["verdict"], info["score"]), ("malicious", 83))
        self.assertEqual(info["valid_until"], "2099-01-01T19:00:00Z")
        self.assertNotIn("earlier_reasons", info)

    def test_suspicious_has_no_evaluation(self):
        self.assertTrue(self._creates(SUSPICIOUS_TOR))
        dm = self._mapped(SUSPICIOUS_TOR)
        self.assertIsNone(dm.evaluation)
        self.assertEqual(dm.tags, ["scanner", "anonymizer", "tor_exit_node"])
        self.assertEqual(dm.additional_info["verdict"], "suspicious")
        self.assertEqual(dm.additional_info["earlier_reasons"], ["c2_download", "malicious_behaviour"])
        # Served after its valid_until: the date is not shown as still valid.
        self.assertNotIn("valid_until", dm.additional_info)

    def test_a_known_service_is_trusted_never_malicious(self):
        self.assertTrue(self._creates(KNOWN_SERVICE))
        dm = self._mapped(KNOWN_SERVICE)
        self.assertEqual((dm.evaluation, dm.reliability), ("trusted", 7))
        self.assertIsNone(dm.tags)
        self.assertEqual(dm.related_threats, [])

    def test_not_seen_creates_no_data_model(self):
        self.assertFalse(self._creates(NOT_SEEN_IPV6))

    def test_a_sample_hash_in_upper_case_is_accepted_in_lower_case(self):
        sample = dict(MALICIOUS["c2"]["samples"][0], sha256=MALICIOUS["c2"]["samples"][0]["sha256"].upper())
        report = dict(MALICIOUS, c2=dict(MALICIOUS["c2"], samples=[sample]))
        with patch("requests.get", return_value=_Answer(report)):
            self.assertEqual(self._analyzer().run(), report)
        self.assertEqual(self._mapped(report).related_threats[-1], sample["sha256"].lower())

    def test_a_country_name_is_not_a_country_code(self):
        dm = self._mapped(dict(MALICIOUS, country="Kosovo", asn=None, evidence_url=None))
        self.assertIsNone(dm.country_code)
        self.assertEqual((dm.asn, dm.org_name, dm.external_references), (None, None, []))

    # --- health check -----------------------------------------------------

    @override_settings(STAGE_CI=False, MOCK_CONNECTIONS=False)
    def test_the_health_check_sends_head_for_a_documentation_address(self):
        analyzer = self._analyzer()
        with patch.object(Whatoblock, "_health_check_key", return_value="dummy_key"):
            for status, up in ((200, True), (429, True), (401, False), (403, False), (502, False)):
                with patch("requests.head", return_value=MockUpResponse(None, status)) as mock_head:
                    self.assertEqual(analyzer.health_check()[0], up)
                args, kwargs = mock_head.call_args
                self.assertEqual(args[0], "https://api.whatoblock.com/v1/ip/192.0.2.1")
                self.assertEqual(kwargs["headers"]["X-API-Key"], "dummy_key")
                self.assertFalse(kwargs["allow_redirects"])

    @override_settings(STAGE_CI=False, MOCK_CONNECTIONS=False)
    @patch("requests.head")
    def test_the_health_check_without_a_key_sends_nothing(self, mock_head):
        with patch.object(Whatoblock, "_health_check_key", return_value=""):
            self.assertEqual(self._analyzer().health_check(), (False, "Missing config api key"))
        mock_head.assert_not_called()
