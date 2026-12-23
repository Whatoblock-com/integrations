# Copyright 2026 whatoblock.com
# SPDX-License-Identifier: Apache-2.0
import json
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest
import requests
import responses

import modules.sfp_whatoblock as whatoblock
from modules.sfp_whatoblock import sfp_whatoblock
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget

API = "https://api.whatoblock.com/v1/ip/"
KEY = "test-key-placeholder"


def later(hours=24):
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def answer(ip, verdict, score=0, reasons=None, **extra):
    body = {
        "ip": ip,
        "seen": verdict != "not_seen",
        "verdict": verdict,
        "score": score,
        "reasons": reasons or [],
        "earlier_reasons": [],
        "first_seen": None if verdict == "not_seen" else "2026-12-20T10:00:00.000Z",
        "last_seen": None if verdict == "not_seen" else "2026-12-23T09:00:00.000Z",
        "valid_until": later() if verdict in ("malicious", "suspicious") else None,
        "evidence_url": f"https://whatoblock.com/tcp-udp-scanner/ip?q={ip}" if ":" not in ip else None,
        "hostname": "host.example.net",
        "sent": {"paths": [{"value": "<script>alert(1)</script>", "events": 1, "last_seen": None}]},
    }
    body.update(extra)
    return body


class FakeTime:
    """A clock that moves only when the module sleeps."""

    def __init__(self):
        self.now = 1000.0
        self.slept = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


@pytest.mark.usefixtures
class TestModuleWhatoblock(unittest.TestCase):

    def setUp(self):
        self.clock = FakeTime()
        patcher = mock.patch.object(whatoblock, "time", self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)

    def module(self, **opts):
        sf = SpiderFoot(self.default_options)
        module = sfp_whatoblock()
        module.setup(sf, dict({"api_key": KEY}, **opts))
        module.setTarget(SpiderFootTarget("192.0.2.0/24", "NETBLOCK_OWNER"))
        # Fixtures use documentation addresses, which the module would not send.
        module.isRoutable = lambda value: whatoblock.globallyRoutable(value) or self.documentation(value)
        module.events = []
        module.notifyListeners = module.events.append
        return module

    @staticmethod
    def documentation(value):
        networks = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
        return any(value in whatoblock.ipaddress.ip_network(n) for n in networks)

    @staticmethod
    def event(eventType, data):
        root = SpiderFootEvent("ROOT", "192.0.2.0/24", "", "")
        return SpiderFootEvent(eventType, data, "sfp_example", root)

    @staticmethod
    def types(module):
        return [e.eventType for e in module.events]

    def test_opts(self):
        module = sfp_whatoblock()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_whatoblock()
        module.setup(sf, dict())

    def test_setup_does_not_change_class_defaults(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_whatoblock()
        module.setup(sf, {"api_key": KEY, "maxlookups": 3})
        self.assertEqual(sfp_whatoblock.opts["api_key"], "")
        self.assertEqual(sfp_whatoblock.opts["maxlookups"], 25)

    def test_watchedEvents_should_return_list(self):
        module = sfp_whatoblock()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_whatoblock()
        self.assertIsInstance(module.producedEvents(), list)

    def test_meta_has_data_source(self):
        meta = sfp_whatoblock.meta
        self.assertEqual(meta["dataSource"]["model"], "FREE_AUTH_LIMITED")
        self.assertTrue(meta["dataSource"]["description"])
        self.assertIn("apikey", meta["flags"])

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_whatoblock()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    @responses.activate
    def test_bad_key_characters_set_errorState_without_request(self):
        module = self.module(api_key="key\u201d")
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertTrue(module.errorState)
        self.assertEqual(len(responses.calls), 0)

    @responses.activate
    def test_malicious_gives_malicious_event_and_raw_data(self):
        responses.add(responses.GET, API + "192.0.2.10", json=answer("192.0.2.10", "malicious", 91, ["c2_server", "scanning"]))
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))

        self.assertEqual(self.types(module), ["MALICIOUS_IPADDR", "RAW_RIR_DATA"])
        text = module.events[0].data
        self.assertIn("whatoblock [192.0.2.10]", text)
        self.assertIn("Verdict: malicious, score 91", text)
        self.assertIn("Reasons: c2_server, scanning", text)
        self.assertIn("Valid until: ", text)
        self.assertIn("<SFURL>https://whatoblock.com/tcp-udp-scanner/ip?q=192.0.2.10</SFURL>", text)
        raw = json.loads(module.events[1].data)
        self.assertEqual(raw["verdict"], "malicious")
        self.assertEqual(raw["score"], 91)
        self.assertFalse(raw["expired"])
        # Attacker controlled text and the host name stay out of the events.
        for evt in module.events:
            self.assertNotIn("script", evt.data)
            self.assertNotIn("host.example.net", evt.data)

        request = responses.calls[0].request
        self.assertEqual(request.headers["X-API-Key"], KEY)
        self.assertEqual(request.headers["Accept-Encoding"], "identity")
        self.assertRegex(request.headers["Idempotency-Key"], r"^[A-Za-z0-9._:-]{1,128}$")
        self.assertNotIn(KEY, request.url)
        self.assertFalse(module.errorState)

    @responses.activate
    def test_affiliate_malicious_gives_affiliate_event(self):
        responses.add(responses.GET, API + "198.51.100.7", json=answer("198.51.100.7", "malicious", 80, ["scanning_broad"]))
        module = self.module()
        module.handleEvent(self.event("AFFILIATE_IPADDR", "198.51.100.7"))
        self.assertEqual(self.types(module), ["MALICIOUS_AFFILIATE_IPADDR", "RAW_RIR_DATA"])

    @responses.activate
    def test_ipv6_malicious_gives_malicious_ipaddr(self):
        responses.add(responses.GET, API + "2001:db8::10", json=answer("2001:db8::10", "malicious", 70, ["exploit_attempt"]))
        module = self.module()
        module.handleEvent(self.event("IPV6_ADDRESS", "2001:DB8:0:0::10"))
        self.assertEqual(self.types(module), ["MALICIOUS_IPADDR", "RAW_RIR_DATA"])
        self.assertNotIn("<SFURL>", module.events[0].data)

    @responses.activate
    def test_suspicious_is_raw_data_only(self):
        responses.add(responses.GET, API + "203.0.113.5", json=answer("203.0.113.5", "suspicious", 35, ["scanning"]))
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "203.0.113.5"))
        self.assertEqual(self.types(module), ["RAW_RIR_DATA"])
        self.assertEqual(json.loads(module.events[0].data)["verdict"], "suspicious")

    @responses.activate
    def test_suspicious_with_earlier_reasons(self):
        body = answer("203.0.113.6", "suspicious", 40, ["malicious_earlier"], earlier_reasons=["c2_download"])
        responses.add(responses.GET, API + "203.0.113.6", json=body)
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "203.0.113.6"))
        self.assertEqual(self.types(module), ["RAW_RIR_DATA"])
        self.assertEqual(json.loads(module.events[0].data)["earlier_reasons"], ["c2_download"])

    @responses.activate
    def test_known_service_is_raw_data_only(self):
        body = answer("192.0.2.53", "known_service", 0, ["allowlisted"], seen=False)
        responses.add(responses.GET, API + "192.0.2.53", json=body)
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.53"))
        self.assertEqual(self.types(module), ["RAW_RIR_DATA"])

    @responses.activate
    def test_not_seen_gives_nothing(self):
        responses.add(responses.GET, API + "192.0.2.99", json=answer("192.0.2.99", "not_seen"))
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.99"))
        self.assertEqual(module.events, [])
        self.assertFalse(module.errorState)

    @responses.activate
    def test_expired_malicious_is_not_reported_malicious(self):
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        responses.add(responses.GET, API + "192.0.2.11", json=answer("192.0.2.11", "malicious", 90, ["c2_server"], valid_until=past))
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.11"))
        self.assertEqual(self.types(module), ["RAW_RIR_DATA"])
        self.assertTrue(json.loads(module.events[0].data)["expired"])

    @responses.activate
    def test_unknown_reasons_are_accepted(self):
        responses.add(responses.GET, API + "192.0.2.12", json=answer("192.0.2.12", "malicious", 88, ["c2_server", "a_new_reason"]))
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.12"))
        self.assertIn("a_new_reason", module.events[0].data)

    @responses.activate
    def test_same_address_is_looked_up_once(self):
        responses.add(responses.GET, API + "192.0.2.10", json=answer("192.0.2.10", "malicious", 91, ["c2_server"]))
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        module.handleEvent(self.event("AFFILIATE_IPADDR", "192.0.2.10"))
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(self.types(module), ["MALICIOUS_IPADDR", "RAW_RIR_DATA", "MALICIOUS_AFFILIATE_IPADDR", "RAW_RIR_DATA"])

    @responses.activate
    def test_mapped_ipv4_is_sent_as_ipv4(self):
        responses.add(responses.GET, API + "192.0.2.10", json=answer("192.0.2.10", "not_seen"))
        module = self.module()
        module.handleEvent(self.event("IPV6_ADDRESS", "::ffff:192.0.2.10"))
        self.assertEqual(responses.calls[0].request.url, API + "192.0.2.10")

    @responses.activate
    def test_private_zone_id_and_invalid_are_not_sent(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_whatoblock()
        module.setup(sf, {"api_key": KEY})
        module.events = []
        module.notifyListeners = module.events.append
        for eventType, data in (
            ("IP_ADDRESS", "10.1.2.3"),
            ("IP_ADDRESS", "192.0.2.10"),
            ("IPV6_ADDRESS", "fe80::1%eth0"),
            ("IPV6_ADDRESS", "2001:db8::1"),
            ("IP_ADDRESS", "999.1.1.1"),
            ("IP_ADDRESS", "192.0.2.0/24"),
            ("NETBLOCK_OWNER", "10.0.0.0/24"),
            # Multicast, the second IPv6 documentation range and IPv6 forms of private and loopback addresses.
            ("IP_ADDRESS", "224.0.0.1"),
            ("IP_ADDRESS", "239.255.255.250"),
            ("IPV6_ADDRESS", "ff02::1"),
            ("IPV6_ADDRESS", "ff0e::1"),
            ("IPV6_ADDRESS", "3fff::1"),
            ("IPV6_ADDRESS", "2002:a00:1::1"),
            ("IPV6_ADDRESS", "2002:7f00:1::1"),
            ("IPV6_ADDRESS", "2002:c0a8:101::1"),
            ("IPV6_ADDRESS", "2002:c000:221::1"),
            ("IPV6_ADDRESS", "64:ff9b::a00:1"),
            ("IPV6_ADDRESS", "64:ff9b::7f00:1"),
            ("IPV6_ADDRESS", "64:ff9b::c000:221"),
            ("IPV6_ADDRESS", "64:ff9b:1::a00:1"),
            ("IPV6_ADDRESS", "::10.0.0.1"),
            ("IPV6_ADDRESS", "::127.0.0.1"),
            ("IPV6_ADDRESS", "::192.168.1.1"),
            ("IPV6_ADDRESS", "::ffff:0:10.0.0.1"),
            ("IPV6_ADDRESS", "::ffff:10.0.0.1"),
            ("IPV6_ADDRESS", "2001:0:c000:201::f5ff:fffe"),
            ("NETBLOCKV6_OWNER", "2002:a00::/120"),
            ("NETBLOCKV6_OWNER", "64:ff9b::a00:0/120"),
            ("NETBLOCKV6_OWNER", "::10.0.0.0/120"),
            ("NETBLOCKV6_OWNER", "3fff::/120"),
            ("NETBLOCK_OWNER", "224.0.0.0/24"),
            ("NETBLOCK_OWNER", "198.18.0.0/24"),
        ):
            module.handleEvent(self.event(eventType, data))
        self.assertEqual(len(responses.calls), 0)
        self.assertFalse(module.errorState)

    @responses.activate
    def test_affiliates_off_sends_nothing(self):
        module = self.module(checkaffiliates=False)
        module.handleEvent(self.event("AFFILIATE_IPADDR", "192.0.2.10"))
        self.assertEqual(len(responses.calls), 0)

    @responses.activate
    def test_401_stops_the_module(self):
        responses.add(responses.GET, API + "192.0.2.10", status=401, json={"error": "unauthorized", "code": "unauthorized", "message": "The API key is not valid."})
        module = self.module()
        with mock.patch.object(module, "error") as error:
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.11"))
        self.assertTrue(module.errorState)
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(module.events, [])
        message = error.call_args[0][0]
        self.assertIn("refused the API key", message)
        self.assertIn("repeated refused keys can block the client address for a while", message)
        self.assertNotIn(KEY, message)

    @responses.activate
    def test_401_without_json_body_stops_the_module(self):
        responses.add(responses.GET, API + "192.0.2.10", status=401, body="<html>denied</html>")
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertTrue(module.errorState)

    @responses.activate
    def test_403_stops_the_module(self):
        for code in ("forbidden", "access_denied"):
            responses.reset()
            responses.add(responses.GET, API + "192.0.2.10", status=403, json={"error": code, "code": code, "message": "x"})
            module = self.module()
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
            self.assertTrue(module.errorState)
            self.assertEqual(len(responses.calls), 1)

    @responses.activate
    def test_quota_exhausted_is_never_retried(self):
        responses.add(
            responses.GET, API + "192.0.2.10", status=429,
            json={"error": "quota_exhausted", "code": "quota_exhausted", "message": "The lookup allowance is used up."},
            headers={"Retry-After": "3600", "X-RateLimit-Reset": "1798070400"},
        )
        module = self.module()
        with mock.patch.object(module, "error") as error:
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.11"))
        self.assertTrue(module.errorState)
        self.assertEqual(len(responses.calls), 1)
        self.assertLess(sum(self.clock.slept), 60)
        self.assertIn("quota_exhausted", error.call_args[0][0])
        self.assertIn("resets at 2026-12-24 00:00 UTC", error.call_args[0][0])

    @responses.activate
    def test_quota_exhausted_with_small_retry_after_is_not_retried(self):
        responses.add(responses.GET, API + "192.0.2.10", status=429, json={"code": "quota_exhausted"}, headers={"Retry-After": "1"})
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertTrue(module.errorState)
        self.assertEqual(len(responses.calls), 1)

    @responses.activate
    def test_rate_limited_is_retried_with_the_same_idempotency_key(self):
        responses.add(responses.GET, API + "192.0.2.10", status=429, json={"code": "rate_limited"}, headers={"Retry-After": "2"})
        responses.add(responses.GET, API + "192.0.2.10", json=answer("192.0.2.10", "malicious", 91, ["c2_server"]))
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertEqual(len(responses.calls), 2)
        keys = {c.request.headers["Idempotency-Key"] for c in responses.calls}
        self.assertEqual(len(keys), 1)
        self.assertGreaterEqual(sum(self.clock.slept), 2)
        self.assertEqual(self.types(module), ["MALICIOUS_IPADDR", "RAW_RIR_DATA"])

    @responses.activate
    def test_rate_limited_without_retry_after_waits_one_second(self):
        responses.add(responses.GET, API + "192.0.2.10", status=429, body="")
        responses.add(responses.GET, API + "192.0.2.10", json=answer("192.0.2.10", "not_seen"))
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertEqual(len(responses.calls), 2)
        self.assertFalse(module.errorState)

    @responses.activate
    def test_rate_limited_retries_are_bounded(self):
        responses.add(responses.GET, API + "192.0.2.10", status=429, json={"code": "rate_limited"}, headers={"Retry-After": "1"})
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertEqual(len(responses.calls), 1 + whatoblock.MAX_RETRIES)
        self.assertFalse(module.errorState)
        self.assertEqual(module.failures, 1)

    @responses.activate
    def test_rate_limited_with_long_retry_after_stops(self):
        responses.add(responses.GET, API + "192.0.2.10", status=429, json={"code": "rate_limited"}, headers={"Retry-After": "900"})
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertEqual(len(responses.calls), 1)
        self.assertTrue(module.errorState)
        self.assertLess(sum(self.clock.slept), 60)

    @responses.activate
    def test_503_with_retry_after_is_retried(self):
        responses.add(responses.GET, API + "192.0.2.10", status=503, json={"code": "unavailable"}, headers={"Retry-After": "30"})
        responses.add(responses.GET, API + "192.0.2.10", json=answer("192.0.2.10", "suspicious", 30, ["scanning"]))
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertEqual(len(responses.calls), 2)
        self.assertGreaterEqual(sum(self.clock.slept), 30)
        self.assertEqual(self.types(module), ["RAW_RIR_DATA"])

    @responses.activate
    def test_5xx_without_retry_after_is_not_retried(self):
        for status in (502, 503, 504, 500, 522):
            responses.reset()
            responses.add(responses.GET, API + "192.0.2.10", status=status, body="<html>error</html>")
            module = self.module()
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
            self.assertEqual(len(responses.calls), 1, status)
            self.assertFalse(module.errorState)
            self.assertEqual(module.events, [])

    @responses.activate
    def test_three_failures_in_a_row_stop_the_module(self):
        for last in range(10, 14):
            responses.add(responses.GET, API + f"192.0.2.{last}", status=502, json={"code": "service_unavailable"})
        module = self.module()
        for last in range(10, 14):
            module.handleEvent(self.event("IP_ADDRESS", f"192.0.2.{last}"))
        self.assertEqual(len(responses.calls), whatoblock.MAX_FAILURES)
        self.assertTrue(module.errorState)

    @responses.activate
    def test_a_success_resets_the_failure_count(self):
        responses.add(responses.GET, API + "192.0.2.10", status=502)
        responses.add(responses.GET, API + "192.0.2.11", status=502)
        responses.add(responses.GET, API + "192.0.2.12", json=answer("192.0.2.12", "not_seen"))
        responses.add(responses.GET, API + "192.0.2.13", status=504)
        module = self.module()
        for last in range(10, 14):
            module.handleEvent(self.event("IP_ADDRESS", f"192.0.2.{last}"))
        self.assertFalse(module.errorState)
        self.assertEqual(module.failures, 1)

    @responses.activate
    def test_redirect_is_not_followed(self):
        for status in (301, 302, 307, 308):
            responses.reset()
            responses.add(responses.GET, API + "192.0.2.10", status=status, headers={"Location": "https://evil.example/collect"})
            responses.add(responses.GET, "https://evil.example/collect", json=answer("192.0.2.10", "malicious", 99, ["c2_server"]))
            module = self.module()
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
            self.assertEqual([c.request.url for c in responses.calls], [API + "192.0.2.10"])
            self.assertEqual(module.events, [])

    @responses.activate
    def test_non_json_and_truncated_answers_are_failures(self):
        for body in ("<html>ok</html>", '{"ip": "192.0.2.10", "verdict": "malic', "", "[]", "null"):
            responses.reset()
            responses.add(responses.GET, API + "192.0.2.10", body=body, content_type="application/json")
            module = self.module()
            with mock.patch.object(module, "error") as error:
                module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
            self.assertEqual(module.events, [])
            self.assertEqual(module.failures, 1)
            self.assertIn("not checked", error.call_args[0][0])

    @responses.activate
    def test_wrong_field_types_are_failures(self):
        broken = (
            {"verdict": "bad"},
            {"reasons": "c2_server"},
            {"reasons": [1, 2]},
            {"earlier_reasons": {"a": 1}},
            {"score": "91"},
            {"score": True},
            {"valid_until": 12},
            {"evidence_url": ["x"]},
            {"ip": None},
        )
        for change in broken:
            responses.reset()
            body = answer("192.0.2.10", "malicious", 91, ["c2_server"])
            body.update(change)
            responses.add(responses.GET, API + "192.0.2.10", json=body)
            module = self.module()
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
            self.assertEqual(module.events, [], change)
            self.assertEqual(module.failures, 1, change)

    @responses.activate
    def test_foreign_evidence_url_is_dropped(self):
        body = answer("192.0.2.10", "malicious", 91, ["c2_server"], evidence_url="https://evil.example/x")
        responses.add(responses.GET, API + "192.0.2.10", json=body)
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertNotIn("evil.example", module.events[0].data)

    @responses.activate
    def test_huge_answers_are_refused(self):
        big = json.dumps(answer("192.0.2.10", "malicious", 91, ["c2_server"], pad="x" * (2 * 1024 * 1024)))
        responses.add(responses.GET, API + "192.0.2.10", body=big, content_type="application/json")
        module = self.module()
        with mock.patch.object(module, "error") as error:
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertEqual(module.events, [])
        self.assertIn("larger than 1 MiB", error.call_args[0][0])

    def test_body_without_length_is_capped_while_reading(self):
        class Streamed:
            headers = {}

            @staticmethod
            def iter_content(chunk_size):
                while True:
                    yield b"x" * chunk_size

        module = self.module()
        with self.assertRaises(whatoblock.LookupFailed):
            module.readBody(Streamed(), self.clock.now + 60)

    def test_slow_body_is_given_up(self):
        clock = self.clock

        class Slow:
            headers = {}

            @staticmethod
            def iter_content(chunk_size):
                while True:
                    clock.now += 5
                    yield b" "

        module = self.module()
        with self.assertRaises(whatoblock.LookupFailed) as caught:
            module.readBody(Slow(), self.clock.now + whatoblock.REQUEST_DEADLINE)
        self.assertIn("did not answer in time", str(caught.exception))

    def test_routable_table_matches_the_api(self):
        ip = whatoblock.ipaddress.ip_address
        expected = {
            "192.0.0.9": True,
            "192.0.0.1": False,
            "192.88.99.1": True,
            "198.18.0.1": False,
            "100.64.0.1": False,
            "240.0.0.1": False,
            "255.255.255.255": False,
            "2001:1::1": True,
            "2001:2::1": False,
            "2001:db8::1": False,
            "3fff::1": False,
            "fc00::1": False,
            "ff02::1": False,
            "::1": False,
            "100::1": False,
        }
        for value, routable in expected.items():
            self.assertEqual(whatoblock.globallyRoutable(whatoblock.embeddedIPv4(ip(value))), routable, value)

    def test_embedded_ipv4_is_unwrapped(self):
        ip = whatoblock.ipaddress.ip_address
        for value in ("::ffff:192.0.2.10", "64:ff9b::c000:20a", "2002:c000:20a::1", "2001:0:c000:201::3fff:fdf5"):
            self.assertEqual(str(whatoblock.embeddedIPv4(ip(value))), "192.0.2.10", value)
        # IPv4 compatible and translated forms and the local NAT64 prefix stay IPv6, which the API does not route.
        for value in ("::192.0.2.10", "::ffff:0:192.0.2.10", "64:ff9b:1::c000:20a"):
            self.assertEqual(whatoblock.embeddedIPv4(ip(value)).version, 6, value)
            self.assertFalse(whatoblock.globallyRoutable(whatoblock.embeddedIPv4(ip(value))), value)

    @responses.activate
    def test_embedded_ipv4_is_looked_up_as_ipv4(self):
        responses.add(responses.GET, API + "192.0.2.10", json=answer("192.0.2.10", "malicious", 91, ["c2_server"]))
        module = self.module()
        for value in ("64:ff9b::c000:20a", "2002:c000:20a::1", "2001:0:c000:201::3fff:fdf5"):
            module.handleEvent(self.event("IPV6_ADDRESS", value))
        self.assertEqual([c.request.url for c in responses.calls], [API + "192.0.2.10"])
        self.assertEqual(self.types(module), ["MALICIOUS_IPADDR", "RAW_RIR_DATA"])

    @responses.activate
    def test_failed_address_is_not_sent_again_as_affiliate(self):
        responses.add(responses.GET, API + "192.0.2.10", status=502)
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        module.handleEvent(self.event("AFFILIATE_IPADDR", "192.0.2.10"))
        self.assertEqual(len(responses.calls), 1)

    @responses.activate
    def test_uncounted_failure_gives_the_lookup_back(self):
        responses.add(responses.GET, API + "192.0.2.10", status=502)
        responses.add(responses.GET, API + "192.0.2.11", status=503, json={"code": "unavailable"})
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertEqual(module.lookups, 0)
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.11"))
        self.assertEqual(module.lookups, 1)

    @responses.activate
    def test_failed_netblock_page_gives_its_reservation_back(self):
        responses.add(responses.GET, API + "192.0.2.0/24", status=502, body="<html>502</html>")
        responses.add(responses.GET, API + "203.0.113.5", json=answer("203.0.113.5", "malicious", 90, ["c2_server"]))
        module = self.module()
        module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/24"))
        self.assertEqual(module.lookups, 0)
        module.handleEvent(self.event("IP_ADDRESS", "203.0.113.5"))
        self.assertEqual(self.types(module), ["MALICIOUS_IPADDR", "RAW_RIR_DATA"])

    @responses.activate
    def test_invalid_cursor_gives_the_page_back(self):
        responses.add(responses.GET, API + "192.0.2.0/24", json=self.page([self.item("192.0.2.10", "suspicious", 30, ["scanning"])], cursor="c1"))
        responses.add(responses.GET, API + "192.0.2.0/24", status=400, json={"code": "invalid_cursor"})
        responses.add(responses.GET, API + "192.0.2.77", json=answer("192.0.2.77", "not_seen"))
        module = self.module()
        module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/24"))
        self.assertEqual(module.lookups, 1)
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.77"))
        self.assertEqual(len(responses.calls), 3)

    @responses.activate
    def test_page_that_may_have_been_counted_keeps_its_reservation(self):
        responses.add(responses.GET, API + "192.0.2.0/24", status=503, json={"code": "unavailable"})
        module = self.module()
        module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/24"))
        self.assertEqual(module.lookups, 25)

    @responses.activate
    def test_netblock_ends_with_a_note_after_max_pages(self):
        for n in range(3):
            responses.add(responses.GET, API + "192.0.2.0/24", json=self.page([], cursor=f"c{n}", counted=1))
        module = self.module()
        with mock.patch.object(whatoblock, "MAX_PAGES", 2), mock.patch.object(module, "info") as info:
            module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/24"))
        self.assertEqual(len(responses.calls), 2)
        self.assertIn("after 2 pages", info.call_args[0][0])
        self.assertEqual(module.covered, [])

    @responses.activate
    def test_out_of_range_reset_still_stops(self):
        responses.add(responses.GET, API + "192.0.2.10", status=429, json={"code": "quota_exhausted"},
                      headers={"Retry-After": "3600", "X-RateLimit-Reset": "99999999999999"})
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.11"))
        self.assertTrue(module.errorState)
        self.assertEqual(len(responses.calls), 1)

    @responses.activate
    def test_deeply_nested_bodies_are_handled(self):
        deep = "[" * 20000
        responses.add(responses.GET, API + "192.0.2.10", body=deep, content_type="application/json")
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertEqual(module.failures, 1)
        self.assertFalse(module.errorState)

        responses.reset()
        responses.add(responses.GET, API + "192.0.2.0/24", body='{"a":' * 20000, content_type="application/json")
        module = self.module()
        module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/24"))
        self.assertEqual(module.failures, 1)

        responses.reset()
        responses.add(responses.GET, API + "192.0.2.10", status=401, body=deep)
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertTrue(module.errorState)

    def test_retry_after_forms(self):
        soon = (datetime.now(timezone.utc) + timedelta(seconds=30)).strftime("%a, %d %b %Y %H:%M:%S GMT")
        far = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%a, %d %b %Y %H:%M:%S GMT")
        cases = {"1.5": 2, " 2 ": 2, "0": 0, "-5": 0, "junk": 61, "nan": 61, "1e400": 61, far: 61}
        for value, expected in cases.items():
            got = sfp_whatoblock.retryAfter({"Retry-After": value})
            if value == far:
                self.assertGreater(got, 60)
            else:
                self.assertEqual(got, expected, value)
        self.assertTrue(25 <= sfp_whatoblock.retryAfter({"Retry-After": soon}) <= 31)
        self.assertIsNone(sfp_whatoblock.retryAfter({}))

    @responses.activate
    def test_fractional_retry_after_is_retried(self):
        responses.add(responses.GET, API + "192.0.2.10", status=429, json={"code": "rate_limited"}, headers={"Retry-After": "1.5"})
        responses.add(responses.GET, API + "192.0.2.10", json=answer("192.0.2.10", "not_seen"))
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertEqual(len(responses.calls), 2)
        self.assertFalse(module.errorState)

    @responses.activate
    def test_hanging_requests_are_bounded(self):
        def hang(request):
            time.sleep(4)
            return (200, {}, json.dumps(answer("192.0.2.10", "not_seen")))

        for last in range(10, 13):
            responses.add_callback(responses.GET, API + f"192.0.2.{last}", callback=hang)
        responses.add(responses.GET, API + "192.0.2.13", json=answer("192.0.2.13", "not_seen"))
        module = self.module()
        with mock.patch.object(whatoblock, "REQUEST_DEADLINE", 0.1), mock.patch.object(module, "error") as error:
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
            module.failures = 0
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.11"))
            module.failures = 0
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.13"))
        self.assertTrue(module.errorState)
        self.assertNotIn(API + "192.0.2.13", [c.request.url for c in responses.calls])
        self.assertIn("still have not finished", error.call_args[0][0])

    @responses.activate
    def test_stop_during_a_slow_request_returns_soon(self):
        started = []

        def slow(request):
            started.append(True)
            time.sleep(3)
            return (200, {}, json.dumps(answer("192.0.2.10", "not_seen")))

        responses.add_callback(responses.GET, API + "192.0.2.10", callback=slow)
        module = self.module()
        module.checkForStop = lambda: bool(started)
        begin = time.monotonic()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertLess(time.monotonic() - begin, 2.5)
        self.assertEqual(module.failures, 0)
        self.assertFalse(module.errorState)

    @responses.activate
    def test_malformed_200_keeps_the_lookup(self):
        body = answer("192.0.2.10", "malicious", 91, ["c2_server"])
        body["verdict"] = ["malicious"]
        responses.add(responses.GET, API + "192.0.2.10", json=body)
        body = answer("192.0.2.11", "malicious", "91", ["c2_server"])
        responses.add(responses.GET, API + "192.0.2.11", json=body)
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.11"))
        self.assertEqual(module.failures, 2)
        self.assertEqual(module.lookups, 2)

    @responses.activate
    def test_malformed_page_keeps_its_reservation(self):
        for page in ({"addresses": None, "next_cursor": None, "counted": 3}, self.page([{"ip": "192.0.2.1", "verdict": 5}])):
            responses.reset()
            responses.add(responses.GET, API + "192.0.2.0/24", json=page)
            module = self.module()
            module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/24"))
            self.assertEqual(module.failures, 1)
            self.assertEqual(module.lookups, 25)

    @responses.activate
    def test_tls_error_before_and_after_the_answer(self):
        responses.add(responses.GET, API + "192.0.2.10", body=requests.exceptions.SSLError("handshake"))
        responses.add(responses.GET, API + "192.0.2.11", json=answer("192.0.2.11", "not_seen"))
        module = self.module()
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        # Nothing reached the API, so the lookup is given back.
        self.assertEqual(module.lookups, 0)

        def broken(res, deadline):
            raise requests.exceptions.SSLError("record layer failure")

        module.readBody = broken
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.11"))
        # The status line had arrived, so the API may have counted it.
        self.assertEqual(module.lookups, 1)
        self.assertEqual(module.failures, 2)

    @responses.activate
    def test_netblocks_of_embedded_ipv4_are_not_sent(self):
        module = self.module()
        module.isRoutable = lambda value: True
        for netblock in ("2002:c000:200::/120", "64:ff9b::c000:200/120", "2001:0:c000:201::/120", "::ffff:c000:200/120"):
            module.handleEvent(self.event("NETBLOCKV6_OWNER", netblock))
        self.assertEqual(len(responses.calls), 0)
        self.assertEqual(module.lookups, 0)

        # The addresses themselves are still looked up as IPv4.
        responses.add(responses.GET, API + "192.0.2.10", json=answer("192.0.2.10", "malicious", 91, ["c2_server"]))
        module.handleEvent(self.event("IPV6_ADDRESS", "64:ff9b::c000:20a"))
        self.assertEqual([c.request.url for c in responses.calls], [API + "192.0.2.10"])

    @responses.activate
    def test_hanging_request_is_given_up(self):
        def hang(request):
            time.sleep(2)
            return (200, {}, json.dumps(answer("192.0.2.10", "malicious", 91, ["c2_server"])))

        responses.add_callback(responses.GET, API + "192.0.2.10", callback=hang)
        module = self.module()
        with mock.patch.object(whatoblock, "REQUEST_DEADLINE", 0.1), mock.patch.object(module, "error") as error:
            started = time.monotonic()
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
            elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.9)
        self.assertEqual(module.events, [])
        self.assertIn("did not answer in time", error.call_args[0][0])
        self.assertIsNone(module.session)

    @responses.activate
    def test_timeout_and_connection_errors_are_failures(self):
        responses.add(responses.GET, API + "192.0.2.10", body=requests.exceptions.ReadTimeout())
        responses.add(responses.GET, API + "192.0.2.11", body=requests.exceptions.ConnectionError())
        module = self.module()
        with mock.patch.object(module, "error") as error:
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
            module.handleEvent(self.event("IP_ADDRESS", "192.0.2.11"))
        self.assertEqual(len(responses.calls), 2)
        self.assertEqual(module.failures, 2)
        self.assertIn("did not answer in time", error.call_args_list[0][0][0])
        self.assertIn("request failed (ConnectionError)", error.call_args_list[1][0][0])

    @responses.activate
    def test_requests_are_paced(self):
        for last in range(10, 13):
            responses.add(responses.GET, API + f"192.0.2.{last}", json=answer(f"192.0.2.{last}", "not_seen"))
        module = self.module()
        for last in range(10, 13):
            module.handleEvent(self.event("IP_ADDRESS", f"192.0.2.{last}"))
        self.assertEqual(len(responses.calls), 3)
        self.assertEqual(self.clock.slept, [1.0, 1.0])

    @responses.activate
    def test_maxlookups_caps_lookups(self):
        for last in range(10, 14):
            responses.add(responses.GET, API + f"192.0.2.{last}", json=answer(f"192.0.2.{last}", "not_seen"))
        module = self.module(maxlookups=2)
        for last in range(10, 14):
            module.handleEvent(self.event("IP_ADDRESS", f"192.0.2.{last}"))
        self.assertEqual(len(responses.calls), 2)
        self.assertFalse(module.errorState)

    def page(self, addresses, cursor=None, counted=None, refusal=None):
        return {
            "range": "192.0.2.0/24",
            "addresses": addresses,
            "next_cursor": cursor,
            "counted": len(addresses) if counted is None else counted,
            "remaining": 10,
            "refusal": refusal,
        }

    @staticmethod
    def item(ip, verdict, score, reasons):
        return {"ip": ip, "verdict": verdict, "score": score, "reasons": reasons, "earlier_reasons": [],
                "first_seen": "2026-12-22T10:00:00.000Z", "last_seen": "2026-12-23T08:00:00.000Z", "asn": 64500}

    @responses.activate
    def test_netblock_owner_lists_in_pages(self):
        responses.add(responses.GET, API + "192.0.2.0/24", json=self.page(
            [self.item("192.0.2.10", "malicious", 90, ["c2_server"]), self.item("192.0.2.20", "suspicious", 30, ["scanning"])],
            cursor="c1"))
        responses.add(responses.GET, API + "192.0.2.0/24", json=self.page([self.item("192.0.2.30", "known_service", 0, ["web_crawler"])]))
        module = self.module()
        module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/24"))

        self.assertEqual(len(responses.calls), 2)
        first, second = (c.request for c in responses.calls)
        self.assertIn("limit=25", first.url)
        self.assertNotIn("cursor", first.url)
        self.assertIn("cursor=c1", second.url)
        self.assertIn("limit=23", second.url)
        self.assertEqual(self.types(module), ["MALICIOUS_NETBLOCK", "RAW_RIR_DATA", "RAW_RIR_DATA", "RAW_RIR_DATA"])
        self.assertIn("whatoblock [192.0.2.10]", module.events[0].data)
        self.assertEqual(module.lookups, 3)

        # Addresses of a netblock listed in full are not looked up again.
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.99"))
        self.assertEqual(len(responses.calls), 2)
        self.assertEqual(self.types(module)[4:], ["MALICIOUS_IPADDR", "RAW_RIR_DATA"])

    @responses.activate
    def test_empty_page_with_cursor_keeps_paging(self):
        responses.add(responses.GET, API + "192.0.2.0/24", json=self.page([], cursor="c1", counted=0))
        responses.add(responses.GET, API + "192.0.2.0/24", json=self.page([self.item("192.0.2.10", "malicious", 90, ["c2_server"])]))
        module = self.module()
        module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/24"))
        self.assertEqual(len(responses.calls), 2)
        self.assertEqual(self.types(module), ["MALICIOUS_NETBLOCK", "RAW_RIR_DATA"])

    @responses.activate
    def test_netblock_member_is_off_by_default(self):
        module = self.module()
        module.handleEvent(self.event("NETBLOCK_MEMBER", "192.0.2.0/24"))
        self.assertEqual(len(responses.calls), 0)

    @responses.activate
    def test_netblock_member_gives_malicious_subnet(self):
        responses.add(responses.GET, API + "192.0.2.0/24", json=self.page([self.item("192.0.2.10", "malicious", 90, ["c2_server"])]))
        module = self.module(subnetlookup=True)
        module.handleEvent(self.event("NETBLOCK_MEMBER", "192.0.2.0/24"))
        self.assertEqual(self.types(module), ["MALICIOUS_SUBNET", "RAW_RIR_DATA"])

    @responses.activate
    def test_ipv6_netblock(self):
        responses.add(responses.GET, API + "2001:db8::/120", json=self.page([self.item("2001:db8::5", "suspicious", 20, ["scanning"])]))
        module = self.module()
        module.handleEvent(self.event("NETBLOCKV6_OWNER", "2001:db8::/120"))
        self.assertEqual(self.types(module), ["RAW_RIR_DATA"])

    @responses.activate
    def test_netblock_sizes(self):
        module = self.module()
        module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/23"))
        module.handleEvent(self.event("NETBLOCKV6_OWNER", "2001:db8::/64"))
        self.assertEqual(len(responses.calls), 0)

        module = self.module(maxnetblock=8)
        module.isRoutable = lambda value: True
        module.handleEvent(self.event("NETBLOCK_OWNER", "198.18.0.0/15"))
        self.assertEqual(len(responses.calls), 0)

    @responses.activate
    def test_netblock_with_host_bits_is_sent_as_network(self):
        responses.add(responses.GET, API + "192.0.2.0/24", json=self.page([]))
        module = self.module()
        module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.77/24"))
        self.assertEqual(len(responses.calls), 1)

    @responses.activate
    def test_netblock_page_respects_maxlookups(self):
        responses.add(responses.GET, API + "192.0.2.0/24", json=self.page(
            [self.item("192.0.2.10", "malicious", 90, ["c2_server"]), self.item("192.0.2.11", "malicious", 90, ["c2_server"])],
            cursor="c1"))
        module = self.module(maxlookups=2)
        module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/24"))
        self.assertEqual(len(responses.calls), 1)
        self.assertIn("limit=2", responses.calls[0].request.url)
        # Not listed in full, so single addresses are still looked up, but the cap is used up.
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.99"))
        self.assertEqual(len(responses.calls), 1)

    @responses.activate
    def test_netblock_quota_refusal_stops(self):
        responses.add(responses.GET, API + "192.0.2.0/24", json=self.page(
            [self.item("192.0.2.10", "malicious", 90, ["c2_server"])], cursor="c1", refusal="quota_exhausted"))
        module = self.module()
        module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/24"))
        self.assertEqual(self.types(module), ["MALICIOUS_NETBLOCK", "RAW_RIR_DATA"])
        self.assertTrue(module.errorState)
        self.assertEqual(len(responses.calls), 1)

    @responses.activate
    def test_netblock_repeated_cursor_stops_paging(self):
        responses.add(responses.GET, API + "192.0.2.0/24", json=self.page([], cursor="same", counted=1))
        module = self.module()
        module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/24"))
        self.assertEqual(len(responses.calls), 2)
        self.assertEqual(module.failures, 1)

    @responses.activate
    def test_netblock_malformed_page(self):
        for page in ({"addresses": None}, {"addresses": [], "next_cursor": 5}, {"addresses": [{"ip": "192.0.2.1"}]}):
            responses.reset()
            responses.add(responses.GET, API + "192.0.2.0/24", json=page)
            module = self.module()
            module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/24"))
            self.assertEqual(module.events, [])
            self.assertEqual(module.failures, 1)

    @responses.activate
    def test_netblock_item_outside_the_netblock_is_ignored(self):
        responses.add(responses.GET, API + "192.0.2.0/24", json=self.page([self.item("198.51.100.1", "malicious", 90, ["c2_server"])]))
        module = self.module()
        module.handleEvent(self.event("NETBLOCK_OWNER", "192.0.2.0/24"))
        self.assertEqual(module.events, [])

    @responses.activate
    def test_stop_requested_during_wait_ends_quietly(self):
        responses.add(responses.GET, API + "192.0.2.10", status=503, json={"code": "unavailable"}, headers={"Retry-After": "30"})
        module = self.module()
        module.checkForStop = lambda: len(responses.calls) > 0
        module.handleEvent(self.event("IP_ADDRESS", "192.0.2.10"))
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(module.events, [])
        self.assertEqual(module.failures, 0)
