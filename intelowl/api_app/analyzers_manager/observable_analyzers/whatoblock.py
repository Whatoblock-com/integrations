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

import ipaddress
import json
import logging
import re
import time
import uuid
from datetime import datetime, timezone

import requests
from django.conf import settings

from api_app.analyzers_manager.classes import ObservableAnalyzer
from api_app.analyzers_manager.exceptions import (
    AnalyzerConfigurationException,
    AnalyzerRunException,
)
from api_app.data_model_manager.enums import DataModelTags

logger = logging.getLogger(__name__)

TIMEOUT = (10, 25)  # connect, read: the API answers within 20 seconds or says it is busy
MAX_BODY = 2 * 1024 * 1024
MAX_ATTEMPTS = 3
MAX_RETRY_AFTER = 30
BUDGET = 90  # seconds for every attempt of one lookup, bodies included, below the soft time limit
KNOWN_SERVICE_RELIABILITY = 7
# A documentation address is checked like any other but never counted.
HEALTH_CHECK_ADDRESS = "192.0.2.1"
EVIDENCE_PREFIX = "https://whatoblock.com/"
VERDICTS = ("malicious", "suspicious", "known_service", "not_seen")
KEY_FORMAT = re.compile(r"[\x21-\x7e]{1,256}")  # printable ASCII without spaces, as a header value needs
SHA256 = re.compile(r"[0-9a-fA-F]{64}")
# The blocks the API answers itself as not globally routable, from the IANA special purpose registries. The most
# specific block decides. An IPv4 address outside them is routable, an IPv6 address only inside 2000::/3 or the
# NAT64 prefix. 6to4 2002::/16, Teredo 2001::/32 and the 6to4 relay 192.88.99.0/24 stay routable.
_SPECIAL = (
    ("0.0.0.0/8", False),
    ("10.0.0.0/8", False),
    ("100.64.0.0/10", False),
    ("127.0.0.0/8", False),
    ("169.254.0.0/16", False),
    ("172.16.0.0/12", False),
    ("192.0.0.0/24", False),
    ("192.0.0.9/32", True),
    ("192.0.0.10/32", True),
    ("192.0.2.0/24", False),
    ("192.168.0.0/16", False),
    ("198.18.0.0/15", False),
    ("198.51.100.0/24", False),
    ("203.0.113.0/24", False),
    ("224.0.0.0/4", False),
    ("240.0.0.0/4", False),
    ("255.255.255.255/32", False),
    ("::/0", False),
    ("64:ff9b::/96", True),
    ("2000::/3", True),
    ("2001::/23", False),
    ("2001::/32", True),
    ("2001:1::1/128", True),
    ("2001:1::2/128", True),
    ("2001:1::3/128", True),
    ("2001:2::/48", False),
    ("2001:3::/32", True),
    ("2001:4:112::/48", True),
    ("2001:10::/28", False),
    ("2001:20::/28", True),
    ("2001:30::/28", True),
    ("2001:db8::/32", False),
    ("3fff::/20", False),
)
SPECIAL_BLOCKS = sorted(
    ((ipaddress.ip_network(block), routable) for block, routable in _SPECIAL),
    key=lambda item: -item[0].prefixlen,
)
NAT64 = ipaddress.ip_network("64:ff9b::/96")
# Reasons that add a tag. Unknown reasons are kept in additional_info only.
SCANNER_REASONS = {"scanning", "scanning_broad", "known_scanner"}
ANONYMIZER_REASONS = {"tor_exit", "residential_proxy", "open_proxy", "datacenter_proxy"}
MALWARE_REASONS = {"c2_server", "c2_download"}


class Whatoblock(ObservableAnalyzer):
    """Look up an IP address in the whatoblock IP Intelligence API.

    One request to https://api.whatoblock.com/v1/ip/<ip> with the key in the
    X-API-Key header (https://whatoblock.com/documentation/ip-lookup-api). The
    report is the API's answer. The data model follows its verdict, never the
    score alone: malicious is evaluated malicious, a known service trusted, and
    suspicious and not_seen get no evaluation. A lookup that fails ends the
    analyzer as failed, so an address that was not checked never reads as clean.
    """

    url: str = "https://api.whatoblock.com/v1/ip/"
    _api_key_name: str

    @classmethod
    def update(cls) -> bool:
        pass

    def run(self):
        key = _checked_key(getattr(self, "_api_key_name", None))
        address = _address(self.observable_name)
        return self._lookup(address, key)

    def _lookup(self, address: str, key: str) -> dict:
        # One fresh key for every attempt of this lookup: a retry of a lookup the API already counted is not
        # counted again on the same UTC day, while the API keeps the key. Another job gets another key.
        headers = {
            "X-API-Key": key,
            "Idempotency-Key": uuid.uuid4().hex,
            "Accept": "application/json",
            "User-Agent": "IntelOwl",
        }
        deadline = time.monotonic() + BUDGET
        for attempt in range(1, MAX_ATTEMPTS + 1):
            status, response, body = _fetch(self.url + address, headers, deadline)
            answer = _json(body)
            if status == 200:
                return _checked_answer(answer)
            if 300 <= status < 400:
                raise AnalyzerRunException(
                    f"whatoblock answered HTTP {status}, a redirect, which is not followed"
                )
            code = answer.get("code") if isinstance(answer, dict) else None
            code = code if isinstance(code, str) else ""
            wait = _retry_after(response.headers)
            if status == 429 and code in ("rate_limited", ""):
                wait = 1 if wait is None else wait
            elif status != 503:
                # quota_exhausted waits for the reset, and a 5xx without Retry-After is not retried.
                wait = None
            if (
                attempt < MAX_ATTEMPTS
                and wait is not None
                and wait <= MAX_RETRY_AFTER
                and time.monotonic() + wait + TIMEOUT[1] < deadline
            ):
                logger.info(f"whatoblock answered HTTP {status} {code}, retrying in {wait} s")
                time.sleep(wait)
                continue
            message = _failure_message(status, code, answer)
            if status == 429:
                # IntelOwl pauses the analyzer for the organization when the key is set in the organization's
                # config and its rate limit timeout is set.
                raise requests.HTTPError(message, response=response)
            raise AnalyzerRunException(message)

    def _do_create_data_model(self) -> bool:
        # not_seen is no opinion, also for an address that is not globally routable.
        if self.report.report.get("verdict") not in ("malicious", "suspicious", "known_service"):
            return False
        return super()._do_create_data_model()

    def _update_data_model(self, data_model) -> None:
        super()._update_data_model(data_model)
        report = self.report.report
        verdict = report["verdict"]
        if verdict == "malicious":
            # Malicious answers score 70 to 100, so the reliability is 7 to 10.
            data_model.evaluation = self.EVALUATIONS.MALICIOUS.value
            data_model.reliability = report["score"] // 10
        elif verdict == "known_service":
            # A verified scanner, crawler, CDN or allowlisted service. Its reasons may still list scanning.
            data_model.evaluation = self.EVALUATIONS.TRUSTED.value
            data_model.reliability = KNOWN_SERVICE_RELIABILITY
        # suspicious: some evidence, not enough to call it malicious, so no evaluation.

        data_model.tags = _tags(report) or None
        asn = report.get("asn") or {}
        data_model.asn = asn.get("number")
        data_model.org_name = (asn.get("name") or "")[:100] or None
        country = report.get("country")
        # The country is an ISO code, or a sensor country name when there is no code.
        if isinstance(country, str) and len(country) == 2 and country.isalpha():
            data_model.country_code = country
        if report.get("evidence_url"):
            data_model.external_references.append(report["evidence_url"])
        data_model.related_threats.extend(_related(report))
        data_model.additional_info = _additional_info(report)

    def health_check(self, user=None) -> tuple:
        if settings.STAGE_CI or settings.MOCK_CONNECTIONS:
            return True, "It is up and running"
        key = self._health_check_key(user)
        if not key:
            return False, "Missing config api key"
        if not KEY_FORMAT.fullmatch(key):
            return False, "The API key holds characters a key never has"
        # HEAD checks the key and looks nothing up, so it is never counted.
        try:
            response = requests.head(
                self.url + HEALTH_CHECK_ADDRESS,
                headers={"X-API-Key": key, "User-Agent": "IntelOwl"},
                timeout=10,
                allow_redirects=False,
            )
        except requests.RequestException as e:
            logger.info(f"healthcheck failed for {self}: {type(e).__name__}")
            return False, "It is NOT up"
        if response.status_code == 200:
            return True, "It is up and running"
        if response.status_code == 429:
            return True, "It is up, the key is rate limited for now"
        if response.status_code == 401:
            return False, "The API key was refused"
        if response.status_code == 403:
            return False, "The account cannot use the API"
        return False, f"It is NOT up (HTTP {response.status_code})"

    def _health_check_key(self, user) -> str:
        params = self._config.parameters.annotate_configured(self._config, user).annotate_value_for_user(
            self._config, user
        )
        for param in params:
            if param.name == "api_key_name" and param.configured and param.value:
                return str(param.value).strip()
        return ""


def _checked_key(value) -> str:
    key = str(value or "").strip()
    if not key:
        raise AnalyzerConfigurationException(
            "No whatoblock API key: set the secret api_key_name in the plugin config"
        )
    if not KEY_FORMAT.fullmatch(key):
        raise AnalyzerConfigurationException(
            "The whatoblock API key holds characters a key never has: check the secret api_key_name"
        )
    return key


def _address(value) -> str:
    text = str(value).strip()
    address = None
    # A zone id or a network is never sent.
    if "%" not in text and "/" not in text:
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            pass
    if address is None:
        raise AnalyzerRunException(f"Not a single IP address: {text[:64]}")
    address = _embedded_ipv4(address) or address
    if not _routable(address):
        raise AnalyzerRunException(f"{text[:64]} is not a globally routable address: nothing was sent")
    return str(address)


def _embedded_ipv4(address):
    # IPv4 mapped, NAT64, 6to4 and Teredo addresses carry an IPv4 address, which the API looks up instead.
    if address.version == 4:
        return None
    if address.ipv4_mapped:
        return address.ipv4_mapped
    if address in NAT64:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if address.sixtofour:
        return address.sixtofour
    if address.teredo:
        return address.teredo[1]
    return None


def _routable(address) -> bool:
    for network, routable in SPECIAL_BLOCKS:
        if address.version == network.version and address in network:
            return routable
    return True


def _fetch(url: str, headers: dict, deadline: float) -> tuple:
    try:
        with requests.get(
            url, headers=headers, timeout=TIMEOUT, allow_redirects=False, stream=True
        ) as response:
            body = bytearray()
            for chunk in response.iter_content(chunk_size=8192):
                body += chunk
                if len(body) > MAX_BODY:
                    raise AnalyzerRunException(
                        f"whatoblock answered HTTP {response.status_code} with a body over 2 MiB, not read"
                    )
                if time.monotonic() > deadline:
                    raise AnalyzerRunException(
                        f"whatoblock did not send its whole answer within {BUDGET} seconds"
                    )
            return response.status_code, response, bytes(body)
    except requests.ReadTimeout:
        raise AnalyzerRunException(f"whatoblock did not answer within {TIMEOUT[1]} seconds") from None
    except requests.RequestException as e:
        # The type only: the message of a connection error is long and says nothing more here.
        raise AnalyzerRunException(
            f"whatoblock not reachable or its answer broke off ({type(e).__name__})"
        ) from None


def _json(body: bytes):
    try:
        return json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError):
        return None


def _retry_after(headers):
    value = headers.get("Retry-After")
    if value is None:
        return None
    try:
        return max(int(value), 0)
    except ValueError:
        return None


def _failure_message(status: int, code: str, answer) -> str:
    text = f"whatoblock answered HTTP {status}" + (f" {code}" if code else "")
    message = answer.get("message") if isinstance(answer, dict) else None
    if isinstance(message, str) and message.strip():
        text += ": " + "".join(c if c.isprintable() else " " for c in message.strip())[:300]
    elif not code:
        text += " without a JSON error body"
    if status == 401:
        text = text.rstrip(".") + (
            ". Check the secret api_key_name: repeated refused keys can block the client address for a while."
        )
    return text


def _parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _is_time(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return _parse_time(value).tzinfo is not None
    except ValueError:
        return False


def _is_strings(value) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _is_count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_asn(value) -> bool:
    return (
        isinstance(value, dict)
        and _is_count(value.get("number"))
        and isinstance(value.get("name"), (str, type(None)))
    )


def _is_c2(value) -> bool:
    if not isinstance(value, dict):
        return False
    samples = value.get("samples", [])
    return (
        _is_strings(value.get("downloads_from", []))
        and isinstance(samples, list)
        and all(isinstance(s, dict) and SHA256.fullmatch(str(s.get("sha256"))) for s in samples)
    )


def _nullable(check):
    return lambda value: value is None or check(value)


# Every field the data model reads. The first four are in every answer.
REQUIRED = {
    "ip": lambda v: isinstance(v, str),
    "verdict": lambda v: v in VERDICTS,
    "score": lambda v: _is_count(v) and v <= 100,
    "reasons": _is_strings,
}
OPTIONAL = {
    "earlier_reasons": _nullable(_is_strings),
    "first_seen": _nullable(_is_time),
    "last_seen": _nullable(_is_time),
    "valid_until": _nullable(_is_time),
    "evidence_url": _nullable(lambda v: isinstance(v, str) and v.startswith(EVIDENCE_PREFIX)),
    "country": _nullable(lambda v: isinstance(v, str)),
    "hostname": _nullable(lambda v: isinstance(v, str)),
    "asn": _nullable(_is_asn),
    "vpn": _nullable(lambda v: isinstance(v, dict)),
    "c2": _nullable(_is_c2),
}


def _checked_answer(answer) -> dict:
    if not isinstance(answer, dict):
        raise AnalyzerRunException("whatoblock answered HTTP 200 with a body that is not a JSON object")
    wrong = [name for name, check in REQUIRED.items() if not check(answer.get(name))]
    wrong += [name for name, check in OPTIONAL.items() if name in answer and not check(answer[name])]
    if wrong:
        raise AnalyzerRunException(
            "whatoblock answered HTTP 200 with unexpected values in: " + ", ".join(wrong)
        )
    return answer


def _tags(report: dict) -> list:
    reasons = set(report["reasons"])
    tags = []
    if reasons & SCANNER_REASONS:
        tags.append(DataModelTags.SCANNER.value)
    if reasons & ANONYMIZER_REASONS or report.get("vpn"):
        tags.append(DataModelTags.ANONYMIZER.value)
    if "tor_exit" in reasons:
        tags.append(DataModelTags.TOR_EXIT_NODE.value)
    if reasons & MALWARE_REASONS:
        tags.append(DataModelTags.MALWARE.value)
    return tags


def _related(report: dict) -> list:
    # The C2 addresses it downloaded from and the samples it served. An address that served its
    # own payload lists itself among the addresses it downloaded from.
    c2 = report.get("c2") or {}
    sources = [source for source in c2.get("downloads_from", []) if source != report["ip"]]
    samples = [sample["sha256"].lower() for sample in c2.get("samples", [])]
    return list(dict.fromkeys(sources + samples))


def _additional_info(report: dict) -> dict:
    info = {"verdict": report["verdict"], "score": report["score"], "reasons": report["reasons"]}
    if report.get("earlier_reasons"):
        info["earlier_reasons"] = report["earlier_reasons"]
    # An answer is served until the next snapshot, so valid_until can already lie in the past.
    valid_until = report.get("valid_until")
    if valid_until and _parse_time(valid_until) > datetime.now(timezone.utc):
        info["valid_until"] = valid_until
    for field in ("first_seen", "last_seen", "hostname"):
        if report.get(field):
            info[field] = report[field]
    return info
