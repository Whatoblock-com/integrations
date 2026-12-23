# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_whatoblock
# Purpose:      Check IP addresses and netblocks against the whatoblock IP
#               Intelligence API.
#
# Author:       whatoblock <noreply@whatoblock.com>
#
# Created:      23/12/2026
# Copyright:    (c) 2026 whatoblock.com
# Licence:      Apache License 2.0
# -------------------------------------------------------------------------------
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

import ipaddress
import json
import math
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import requests

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

VERSION = "1.0.0"
API_URL = "https://api.whatoblock.com/v1/ip/"
USER_AGENT = "whatoblock-spiderfoot/" + VERSION
CONNECT_TIMEOUT = 10
# The API answers within 18 seconds or sends its own 503.
READ_TIMEOUT = 25
# A whole request, body included, ends after this many seconds.
REQUEST_DEADLINE = 40
MAX_BODY_BYTES = 1024 * 1024
# A rate limit or a busy moment is waited out when the API asks for at most this many seconds.
MAX_RETRY_AFTER = 60
MAX_RETRIES = 2
# One request per second at most, the rate every account allows.
MIN_INTERVAL = 1.0
PAGE_SIZE = 50
MAX_PAGES = 100
# After this many failed lookups in a row the module stops for the scan.
MAX_FAILURES = 3
# Requests given up on that may still be reading. With this many the module stops for the scan.
MAX_HANGING = 2
# The largest network a range page accepts, per IP version.
LARGEST_RANGE = {4: 16, 6: 48}
VERDICTS = ("malicious", "suspicious", "known_service", "not_seen")
CODE_PATTERN = re.compile(r"^[a-z0-9_]{1,64}$")
EVIDENCE_PATTERN = re.compile(r"^https://whatoblock\.com/[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]{0,400}$")

# The blocks the API answers as not_globally_routable without counting them, after the IANA special purpose
# registries. The most specific block decides, so a routable block inside a larger one stays routable. Every IPv6
# address outside 2000::/3 is not routable, ::/96, ::ffff:0:0:0/96 and 64:ff9b:1::/48 included.
SPECIAL_IPV4 = (
    ("0.0.0.0/8", False), ("10.0.0.0/8", False), ("100.64.0.0/10", False), ("127.0.0.0/8", False),
    ("169.254.0.0/16", False), ("172.16.0.0/12", False), ("192.0.0.0/24", False), ("192.0.0.9/32", True),
    ("192.0.0.10/32", True), ("192.0.2.0/24", False), ("192.168.0.0/16", False), ("198.18.0.0/15", False),
    ("198.51.100.0/24", False), ("203.0.113.0/24", False), ("224.0.0.0/4", False), ("240.0.0.0/4", False),
    ("255.255.255.255/32", False),
)
SPECIAL_IPV6 = (
    ("::/0", False), ("64:ff9b::/96", True), ("2000::/3", True), ("2001::/23", False), ("2001::/32", True),
    ("2001:1::1/128", True), ("2001:1::2/128", True), ("2001:1::3/128", True), ("2001:2::/48", False),
    ("2001:3::/32", True), ("2001:4:112::/48", True), ("2001:10::/28", False), ("2001:20::/28", True),
    ("2001:30::/28", True), ("2001:db8::/32", False), ("3fff::/20", False),
)
RULES = {
    version: sorted(((ipaddress.ip_network(n), r) for n, r in table), key=lambda rule: -rule[0].prefixlen)
    for version, table in ((4, SPECIAL_IPV4), (6, SPECIAL_IPV6))
}
NAT64 = ipaddress.ip_network("64:ff9b::/96")


def embeddedIPv4(address):
    """The address the API answers for: an IPv6 address that carries an IPv4 address is answered as that one.

    Args:
        address: ipaddress address

    Returns:
        ipaddress address: the IPv4 address inside a mapped, NAT64, 6to4 or Teredo address, else the address
    """
    if address.version == 4:
        return address
    if address.ipv4_mapped:
        return address.ipv4_mapped
    if address in NAT64:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if address.sixtofour:
        return address.sixtofour
    if address.teredo:
        return address.teredo[1]
    return address


def globallyRoutable(address):
    """Whether the API can have data on an address, by the same blocks the API uses.

    Args:
        address: ipaddress address, already passed through embeddedIPv4()

    Returns:
        bool: globally routable
    """
    for network, routable in RULES[address.version]:
        if address in network:
            return routable
    return address.version == 4


class LookupFailed(Exception):
    """The request failed, so the addresses it asked for were not checked.

    stop: the module stops for this scan. counted: the API may have counted the request.
    """

    def __init__(self, message, stop=False, counted=False):
        super().__init__(message)
        self.stop = stop
        self.counted = counted


class sfp_whatoblock(SpiderFootPlugin):

    meta = {
        'name': "whatoblock",
        'summary': "Check IP addresses and netblocks against the whatoblock IP Intelligence API.",
        'flags': ["apikey"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://whatoblock.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://whatoblock.com/documentation/ip-lookup-api",
                "https://github.com/Whatoblock-com/integrations/tree/main/spiderfoot",
                "https://whatoblock.com/pricing#api-plans",
            ],
            'apiKeyInstructions': [
                "Visit https://whatoblock.com/ and create a free account",
                "Confirm your email address",
                "Navigate to https://dash.whatoblock.com/profile",
                "The API key is listed under API keys",
            ],
            'favIcon': "https://whatoblock.com/favicon.ico",
            'logo': "https://whatoblock.com/public/images/logo-small-comp-crop.png",
            'description': "whatoblock records scanning, exploit attempts, proxy traffic and botnet C2 activity "
            "with its own sensors. The IP Intelligence API answers each address with a verdict "
            "(malicious, suspicious, known_service or not_seen), a score from 0 to 100, the reasons "
            "behind it and a link to the evidence.",
        }
    }

    opts = {
        'api_key': '',
        'checkaffiliates': True,
        'netblocklookup': True,
        'maxnetblock': 24,
        'maxv6netblock': 120,
        'subnetlookup': False,
        'maxsubnet': 24,
        'maxv6subnet': 120,
        'maxlookups': 25,
    }

    optdescs = {
        'api_key': "whatoblock API key, from your profile on whatoblock.com.",
        'checkaffiliates': "Apply checks to affiliates?",
        'netblocklookup': "Look up netblocks deemed to be owned by your target? One request lists every address we saw in the netblock.",
        'maxnetblock': "If looking up owned netblocks, the maximum IPv4 netblock size to look up (CIDR value, 24 = /24, 16 = /16). The API accepts up to /16.",
        'maxv6netblock': "If looking up owned netblocks, the maximum IPv6 netblock size to look up (CIDR value). The API accepts up to /48.",
        'subnetlookup': "Look up subnets which your target is a part of? Every address we saw there counts as a lookup.",
        'maxsubnet': "If looking up subnets, the maximum IPv4 subnet size to look up (CIDR value, 24 = /24, 16 = /16). The API accepts up to /16.",
        'maxv6subnet': "If looking up subnets, the maximum IPv6 subnet size to look up (CIDR value). The API accepts up to /48.",
        'maxlookups': "Maximum number of lookups per scan. Each address looked up counts one, and each address a netblock lists counts one. 0 = unlimited.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        # Answers by address, so an address that comes back as another event type is not looked up again.
        self.answers = self.tempStorage()
        # Netblocks listed in full, with the addresses each one listed.
        self.covered = list()
        self.lookups = 0
        self.failures = 0
        self.limitNoted = False
        # Addresses whose lookup was sent, answered or not, so a failed one is not sent again.
        self.tried = self.tempStorage()
        self.lastRequest = None
        self.session = None
        self.hanging = list()
        self.errorState = False

        self.opts = dict(self.opts)
        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "AFFILIATE_IPADDR",
            "AFFILIATE_IPV6_ADDRESS",
            "NETBLOCK_OWNER",
            "NETBLOCKV6_OWNER",
            "NETBLOCK_MEMBER",
            "NETBLOCKV6_MEMBER",
        ]

    def producedEvents(self):
        return [
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_NETBLOCK",
            "MALICIOUS_SUBNET",
            "RAW_RIR_DATA",
        ]

    def isRoutable(self, address):
        """Whether the API can have data on an address.

        The API answers private, reserved, documentation and multicast addresses with not_seen and does not count
        them, so the module does not send them at all.

        Args:
            address: ipaddress address, already passed through embeddedIPv4()

        Returns:
            bool: globally routable
        """
        return globallyRoutable(address)

    def intOpt(self, name):
        try:
            return int(self.opts.get(name) or 0)
        except (TypeError, ValueError):
            return 0

    def reserve(self, wanted):
        """Take up to wanted lookups from what maxlookups leaves for this scan.

        Args:
            wanted (int): lookups the next request may use

        Returns:
            int: lookups granted, 0 when the limit is reached
        """
        limit = self.intOpt('maxlookups')
        if limit <= 0:
            return wanted

        granted = min(wanted, limit - self.lookups)
        if granted > 0:
            return granted

        if not self.limitNoted:
            self.info(f"Reached maxlookups ({limit}) for this scan, further addresses are not checked by whatoblock.")
            self.limitNoted = True
        return 0

    def pause(self, seconds):
        """Sleep, but give up early when the scan is stopped.

        Args:
            seconds (float): time to wait

        Returns:
            bool: False when the scan was stopped
        """
        end = time.monotonic() + seconds
        while True:
            if self.checkForStop():
                return False
            left = end - time.monotonic()
            if left <= 0:
                return True
            time.sleep(min(left, 1.0))

    def pace(self):
        """Keep at least MIN_INTERVAL between two requests.

        Returns:
            bool: False when the scan was stopped
        """
        if self.lastRequest is not None:
            wait = self.lastRequest + MIN_INTERVAL - time.monotonic()
            if wait > 0 and not self.pause(wait):
                return False
        self.lastRequest = time.monotonic()
        return True

    def readBody(self, res, deadline):
        """The response body, at most MAX_BODY_BYTES, read before the deadline.

        Args:
            res (requests.Response): streamed response
            deadline (float): time.monotonic() value the body must be read by

        Returns:
            bytes: body

        Raises:
            LookupFailed: body too large or too slow
        """
        try:
            length = int(res.headers.get('Content-Length') or 0)
        except ValueError:
            length = 0
        if length > MAX_BODY_BYTES:
            raise LookupFailed("whatoblock API sent an answer larger than 1 MiB", counted=True)

        content = bytearray()
        for chunk in res.iter_content(chunk_size=65536):
            content += chunk
            if len(content) > MAX_BODY_BYTES:
                raise LookupFailed("whatoblock API sent an answer larger than 1 MiB", counted=True)
            if time.monotonic() > deadline:
                raise LookupFailed("whatoblock API did not answer in time", counted=True)
        return bytes(content)

    def fetch(self, session, url, headers, params):
        """Send one GET request, without following redirects, and read the answer.

        Args:
            session (requests.Session): session to send it with
            url (str): API URL
            headers (dict): request headers
            params (dict): query parameters

        Returns:
            tuple: status code, response headers, body

        Raises:
            LookupFailed: no usable answer
        """
        deadline = time.monotonic() + REQUEST_DEADLINE
        # Set once the status line arrived: from then on the API may have counted the request.
        responded = False
        try:
            # Redirects are not followed: requests would send X-API-Key along to the new location.
            with session.get(
                url,
                headers=headers,
                params=params,
                timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
                allow_redirects=False,
                stream=True,
            ) as res:
                responded = True
                if 300 <= res.status_code < 400:
                    raise LookupFailed(f"whatoblock API {res.status_code}: redirect not followed")
                return res.status_code, res.headers, self.readBody(res, deadline)
        except (requests.exceptions.ConnectTimeout, requests.exceptions.ProxyError, requests.exceptions.SSLError) as e:
            # Before an answer the request never reached the API. A TLS error while the body is read comes after it.
            raise LookupFailed(f"whatoblock API request failed ({type(e).__name__})", counted=responded) from None
        except requests.exceptions.Timeout:
            raise LookupFailed("whatoblock API did not answer in time", counted=True) from None
        except requests.exceptions.ChunkedEncodingError:
            raise LookupFailed("whatoblock API sent an incomplete answer", counted=True) from None
        except requests.exceptions.RequestException as e:
            raise LookupFailed(f"whatoblock API request failed ({type(e).__name__})", counted=True) from None

    def send(self, url, headers, params):
        """Send one request and give up when it has not finished within REQUEST_DEADLINE.

        requests limits the connect and each read on their own, not the whole request, so a body that
        trickles in could hold the scan for hours. The request runs in its own thread instead.

        Args:
            url (str): API URL
            headers (dict): request headers
            params (dict): query parameters

        Returns:
            tuple: status code, response headers, body, None when the scan was stopped

        Raises:
            LookupFailed: no usable answer
        """
        self.hanging = [t for t in self.hanging if t.is_alive()]
        if len(self.hanging) >= MAX_HANGING:
            raise LookupFailed(
                "Earlier requests to the whatoblock API still have not finished. No further lookups are sent in this scan.",
                stop=True,
            )

        if self.session is None:
            # getSession() applies the SOCKS proxy set in SpiderFoot's settings.
            self.session = self.sf.getSession()
        session = self.session
        holder = dict()

        def work():
            try:
                holder['result'] = self.fetch(session, url, headers, params)
            except Exception as e:  # handed to the caller below
                holder['error'] = e

        worker = threading.Thread(target=work, name="sfp_whatoblock request", daemon=True)
        worker.start()
        # Waited for in steps of about a second, so a stopped scan does not wait for a slow answer.
        steps = math.ceil(REQUEST_DEADLINE + 1)
        for _ in range(steps):
            worker.join((REQUEST_DEADLINE + 1) / steps)
            if not worker.is_alive() or self.checkForStop():
                break
        if worker.is_alive():
            # The worker ends by its own read timeout or when the scan process exits. Closing its response
            # here would wait for the read it is blocked in. Its session is not used again.
            self.hanging.append(worker)
            self.session = None
            if self.checkForStop():
                return None
            raise LookupFailed("whatoblock API did not answer in time", counted=True)
        error = holder.get('error')
        if isinstance(error, LookupFailed):
            raise LookupFailed(str(error), error.stop, error.counted)
        if error is not None:
            raise LookupFailed(f"whatoblock API request failed ({type(error).__name__})", counted=True)
        return holder['result']

    @staticmethod
    def retryAfter(headers):
        """Seconds the API asks to wait.

        Args:
            headers (dict): response headers

        Returns:
            int: seconds, None when the header is missing, MAX_RETRY_AFTER + 1 when it cannot be read
        """
        value = headers.get('Retry-After')
        if value is None:
            return None
        value = str(value).strip()
        try:
            seconds = float(value)
        except ValueError:
            seconds = None
        if seconds is not None:
            return max(math.ceil(seconds), 0) if math.isfinite(seconds) else MAX_RETRY_AFTER + 1
        # Retry-After can also be an HTTP date.
        try:
            when = parsedate_to_datetime(value)
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            return max(math.ceil((when - datetime.now(timezone.utc)).total_seconds()), 0)
        except (TypeError, ValueError, IndexError, OverflowError, AttributeError):
            return MAX_RETRY_AFTER + 1

    @staticmethod
    def resetText(headers):
        try:
            reset = int(headers.get('X-RateLimit-Reset'))
            when = datetime.fromtimestamp(reset, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        except (TypeError, ValueError, OverflowError, OSError):
            return ""
        return f", it resets at {when}"

    def request(self, url, apiKey, params=None):
        """Call the API and return its JSON answer.

        A rate limit or a busy moment is retried when the API sends a Retry-After of at most
        MAX_RETRY_AFTER seconds. Retries carry the same Idempotency-Key.

        Args:
            url (str): API URL
            apiKey (str): API key
            params (dict): query parameters

        Returns:
            dict: answer, None when the scan was stopped

        Raises:
            LookupFailed: no answer, stop set when the module must stop for this scan
        """
        headers = {
            'X-API-Key': apiKey,
            'Accept': "application/json",
            'User-Agent': USER_AGENT,
            'Idempotency-Key': uuid.uuid4().hex,
            # Answers are small. Compressed ones would be inflated in large pieces before the size cap applies.
            'Accept-Encoding': "identity",
        }
        attempt = 0
        # Whether the API may have counted one of the tries.
        counted = False
        while True:
            if not self.pace():
                return None

            try:
                sent = self.send(url, headers, params)
            except LookupFailed as e:
                raise LookupFailed(str(e), e.stop, e.counted or counted) from None
            if sent is None:
                return None
            status, resHeaders, content = sent
            # A 200, or a 5xx that can come after the work was done, may have been counted.
            counted = counted or status in (200, 500, 503, 504) or status >= 520

            try:
                body = json.loads(content)
            except (ValueError, RecursionError):
                body = None

            if status == 200:
                if not isinstance(body, dict):
                    raise LookupFailed("whatoblock API sent a malformed answer", counted=True)
                return body

            # Errors from a proxy or CDN on the way can be HTML or empty, so the status decides.
            code = body.get('code') if isinstance(body, dict) else None
            code = code if isinstance(code, str) and CODE_PATTERN.match(code) else ""
            wait = self.retryAfter(resHeaders)
            label = f"{status} {code}".rstrip()

            if status == 401:
                raise LookupFailed(
                    "whatoblock API refused the API key (401). Check the key in the module settings. "
                    "No further lookups are sent in this scan, because repeated refused keys can block "
                    "the client address for a while.",
                    stop=True,
                )

            if status == 403:
                raise LookupFailed(
                    f"whatoblock API {label}: the account or this client address may not use the API. "
                    "No further lookups are sent in this scan.",
                    stop=True,
                )

            if status == 429 and code == "quota_exhausted":
                raise LookupFailed(
                    f"whatoblock API 429 quota_exhausted: the lookup allowance is used up{self.resetText(resHeaders)}. "
                    "No further lookups are sent in this scan.",
                    stop=True,
                )

            if status == 429:
                wait = 1 if wait is None else wait
                if wait > MAX_RETRY_AFTER:
                    raise LookupFailed(
                        f"whatoblock API {label}: asked to wait {wait} seconds. "
                        "No further lookups are sent in this scan.",
                        stop=True,
                    )
            elif status < 500 or wait is None or wait > MAX_RETRY_AFTER:
                # A 5xx without Retry-After (502, 504, a CDN error page) asks for a long backoff,
                # longer than a scan should wait for one address.
                raise LookupFailed(f"whatoblock API {label}", counted=counted)

            if attempt >= MAX_RETRIES:
                raise LookupFailed(f"whatoblock API {label}, still after {MAX_RETRIES} retries", counted=counted)
            attempt += 1
            self.debug(f"whatoblock API {label}, trying again in {wait} seconds")
            if not self.pause(wait):
                return None

    @staticmethod
    def isCodeList(value):
        return value is None or (isinstance(value, list) and all(isinstance(v, str) for v in value))

    def checkedAnswer(self, answer):
        """The answer, if the fields the module reads have the documented types.

        Args:
            answer (dict): one answer or one listed address of a page

        Returns:
            dict: answer

        Raises:
            LookupFailed: malformed answer, counted: the API answered 200
        """
        if not isinstance(answer, dict) or answer.get('verdict') not in VERDICTS:
            raise LookupFailed("whatoblock API sent an answer without a verdict", counted=True)
        if not isinstance(answer.get('ip'), str):
            raise LookupFailed("whatoblock API sent a malformed answer", counted=True)
        score = answer.get('score')
        if score is not None and (isinstance(score, bool) or not isinstance(score, int)):
            raise LookupFailed("whatoblock API sent a malformed answer", counted=True)
        if not (self.isCodeList(answer.get('reasons')) and self.isCodeList(answer.get('earlier_reasons'))):
            raise LookupFailed("whatoblock API sent a malformed answer", counted=True)
        for field in ('valid_until', 'first_seen', 'last_seen', 'evidence_url'):
            if not isinstance(answer.get(field), (str, type(None))):
                raise LookupFailed("whatoblock API sent a malformed answer", counted=True)
        return answer

    @staticmethod
    def parseTime(value):
        """An ISO 8601 time with a zone, None when it is missing or cannot be read.

        Args:
            value (str): time from the API

        Returns:
            datetime: time
        """
        if not isinstance(value, str):
            return None
        try:
            when = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return when if when.tzinfo is not None else None

    def report(self, event, ip, answer, maliciousType):
        """Turn one answer into events.

        malicious gives a MALICIOUS_* event and RAW_RIR_DATA, suspicious and known_service
        RAW_RIR_DATA only, not_seen nothing.

        Args:
            event (SpiderFootEvent): source event
            ip (str): the address the answer is about
            answer (dict): checked answer
            maliciousType (str): event type for a malicious verdict
        """
        verdict = answer['verdict']
        if verdict == "not_seen":
            self.debug(f"{ip} not seen by whatoblock")
            return

        reasons = [r for r in answer.get('reasons') or [] if CODE_PATTERN.match(r)]
        earlier = [r for r in answer.get('earlier_reasons') or [] if CODE_PATTERN.match(r)]
        score = answer.get('score')
        url = answer.get('evidence_url')
        url = url if url and EVIDENCE_PATTERN.match(url) else None

        # A page lists no valid_until. An answer is served until the next data load, so its
        # valid_until can already lie in the past: the verdict has expired then.
        validUntil = self.parseTime(answer.get('valid_until'))
        expired = validUntil is not None and validUntil <= datetime.now(timezone.utc)

        lines = [f"whatoblock [{ip}]", f"Verdict: {verdict}" + (f", score {score}" if score is not None else "")]
        if reasons:
            lines.append("Reasons: " + ", ".join(reasons))
        if earlier:
            lines.append("Earlier reasons: " + ", ".join(earlier))
        if validUntil and not expired:
            lines.append(f"Valid until: {answer['valid_until']}")
        if url:
            lines.append(f"<SFURL>{url}</SFURL>")

        if verdict == "malicious" and not expired:
            self.info(f"Malicious IP address {ip} found by whatoblock")
            self.notifyListeners(SpiderFootEvent(maliciousType, "\n".join(lines), self.__name__, event))

        raw = {
            'source': "whatoblock",
            'ip': ip,
            'verdict': verdict,
            'score': score,
            'reasons': reasons,
            'earlier_reasons': earlier,
            'valid_until': answer['valid_until'] if validUntil else None,
            'expired': expired,
            'first_seen': answer['first_seen'] if self.parseTime(answer.get('first_seen')) else None,
            'last_seen': answer['last_seen'] if self.parseTime(answer.get('last_seen')) else None,
            'evidence_url': url,
        }
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(raw), self.__name__, event))

    def failed(self, error, what):
        """Log a failed request and stop the module when it must stop.

        Args:
            error (LookupFailed): what went wrong
            what (str): the address or netblock that was not checked
        """
        if error.stop:
            self.error(str(error))
            self.errorState = True
            return

        self.failures += 1
        self.error(f"{what} not checked: {error}")
        if self.failures >= MAX_FAILURES:
            self.error(f"whatoblock API failed {self.failures} times in a row. No further lookups are sent in this scan.")
            self.errorState = True

    def coveredItem(self, address):
        """What a netblock listed in full said about an address.

        Args:
            address: ipaddress address

        Returns:
            dict: the listed address, None when the netblock did not list it, False when no netblock covers it
        """
        for network, items in self.covered:
            if address.version == network.version and address in network:
                return items.get(str(address))
        return False

    def handleAddress(self, event, apiKey):
        eventName = event.eventType
        eventData = event.data.strip()

        maliciousType = "MALICIOUS_AFFILIATE_IPADDR" if eventName.startswith("AFFILIATE_") else "MALICIOUS_IPADDR"

        try:
            # Python accepts a zone id (fe80::1%eth0), the API does not.
            address = None if "%" in eventData else ipaddress.ip_address(eventData)
        except ValueError:
            address = None
        if address is None:
            self.debug(f"Not a single IP address, skipping: {eventData[:64]}")
            return

        # The API answers a mapped, NAT64, 6to4 or Teredo address as the IPv4 address inside.
        address = embeddedIPv4(address)
        ip = str(address)

        if not self.isRoutable(address):
            self.debug(f"Skipping {ip}, not globally routable")
            return

        dedupKey = f"{maliciousType} {ip}"
        if dedupKey in self.results:
            self.debug(f"Skipping {ip}, already checked.")
            return
        self.results[dedupKey] = True

        answer = self.answers.get(ip)
        if answer is None:
            item = self.coveredItem(address)
            if item is not False:
                self.debug(f"{ip} lies in a netblock already looked up")
                if item:
                    self.report(event, ip, item, maliciousType)
                return

            if ip in self.tried:
                self.debug(f"Skipping {ip}, its lookup failed earlier in this scan.")
                return

            if not self.reserve(1):
                return
            self.lookups += 1
            self.tried[ip] = True

            self.debug(f"Looking up {ip} with whatoblock")
            try:
                answer = self.request(API_URL + ip, apiKey)
                if answer is None:
                    return
                answer = self.checkedAnswer(answer)
            except LookupFailed as e:
                if not e.counted:
                    # The API counted nothing, so the lookup is given back to maxlookups.
                    self.lookups -= 1
                self.failed(e, ip)
                return
            self.failures = 0
            self.answers[ip] = answer

        self.report(event, ip, answer, maliciousType)

    def handleNetblock(self, event, apiKey):
        eventName = event.eventType
        eventData = event.data.strip()
        owned = eventName.endswith("_OWNER")

        if not self.opts['netblocklookup' if owned else 'subnetlookup']:
            return

        try:
            network = ipaddress.ip_network(eventData, strict=False)
        except ValueError:
            self.debug(f"Not a netblock, skipping: {eventData[:64]}")
            return

        if network.version == 4:
            maxSize = self.intOpt('maxnetblock' if owned else 'maxsubnet')
        else:
            maxSize = self.intOpt('maxv6netblock' if owned else 'maxv6subnet')
        if network.prefixlen < max(maxSize, LARGEST_RANGE[network.version]):
            self.debug(f"Network size bigger than permitted: {network.prefixlen} < {max(maxSize, LARGEST_RANGE[network.version])}")
            return

        # The API answers a NAT64, 6to4 or Teredo address as the IPv4 address inside, but lists such a range as
        # IPv6, where it records nothing. The addresses themselves are still looked up when they come as events.
        first, last = embeddedIPv4(network.network_address), embeddedIPv4(network.broadcast_address)
        if network.version == 6 and (first.version == 4 or last.version == 4):
            self.debug(f"Skipping {network}, it holds IPv4 addresses in IPv6 form, which the API does not list as a range")
            return

        # The first and the last address are judged as the API judges single addresses.
        if not (self.isRoutable(first) and self.isRoutable(last)):
            self.debug(f"Skipping {network}, not globally routable")
            return

        if str(network) in self.results:
            self.debug(f"Skipping {network}, already checked.")
            return
        self.results[str(network)] = True

        maliciousType = "MALICIOUS_NETBLOCK" if owned else "MALICIOUS_SUBNET"
        url = f"{API_URL}{network.network_address}/{network.prefixlen}"
        items = dict()
        cursor = None
        cursors = set()
        complete = False

        self.debug(f"Looking up netblock {network} with whatoblock")
        for _ in range(MAX_PAGES):
            size = self.reserve(PAGE_SIZE)
            if not size:
                break

            params = {'limit': str(size)}
            if cursor:
                params['cursor'] = cursor

            self.lookups += size
            try:
                page = self.request(url, apiKey, params)
                if page is None:
                    return
                addresses = page.get('addresses')
                cursor = page.get('next_cursor')
                counted = page.get('counted')
                if not isinstance(addresses, list) or not isinstance(cursor, (str, type(None))):
                    raise LookupFailed("whatoblock API sent a malformed answer", counted=True)
                listed = [self.checkedAnswer(item) for item in addresses]
            except LookupFailed as e:
                if not e.counted:
                    # The API counted nothing, so the page is given back to maxlookups.
                    self.lookups -= size
                self.failed(e, str(network))
                return
            self.failures = 0

            # The cap counts what the page used, not what it could have used.
            used = counted if isinstance(counted, int) and not isinstance(counted, bool) else len(listed)
            self.lookups += min(max(used, 0), size) - size

            for item in listed:
                try:
                    address = ipaddress.ip_address(item['ip'])
                except ValueError:
                    continue
                if address not in network:
                    continue
                items[str(address)] = item
                self.report(event, str(address), item, maliciousType)

            if page.get('refusal') == "quota_exhausted":
                self.error(
                    f"whatoblock API: the lookup allowance ran out while listing {network}. "
                    "No further lookups are sent in this scan."
                )
                self.errorState = True
                return

            if cursor is None:
                complete = True
                break
            if cursor in cursors:
                self.failed(LookupFailed("whatoblock API sent the same page twice"), str(network))
                return
            cursors.add(cursor)
        else:
            self.info(f"Stopped listing {network} after {MAX_PAGES} pages, the rest of it is not checked by whatoblock.")

        if complete:
            self.covered.append((network, items))

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        apiKey = str(self.opts['api_key'] or "").strip()
        if not apiKey:
            self.error(f"You enabled {self.__class__.__name__} but did not set an API key!")
            self.errorState = True
            return

        if not (apiKey.isascii() and apiKey.isprintable()):
            self.error("The whatoblock API key holds characters no key has. Copy it again from your whatoblock profile.")
            self.errorState = True
            return

        if not isinstance(eventData, str):
            return

        if eventName.startswith("AFFILIATE_") and not self.opts['checkaffiliates']:
            return

        if eventName.startswith("NETBLOCK"):
            self.handleNetblock(event, apiKey)
        else:
            self.handleAddress(event, apiKey)

# End of sfp_whatoblock class
