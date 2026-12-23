"""Client for the whatoblock IP Intelligence API, standard library only."""

import hashlib
import http.client
import ipaddress
import json
import os
import re
import ssl
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime

DEFAULT_BASE_URL = "https://api.whatoblock.com"
DEFAULT_BATCH_SIZE = 50
MAX_BATCH_SIZE = 1000
# A rate limit or a busy moment is waited out once, when the API asks for this many seconds or less.
MAX_RETRY_WAIT = 60
MIN_INTERVAL = 1.0
# The API answers within 20 seconds, or sends its own 503.
TIMEOUT = 30
# The API refuses to send an answer over 8 MiB (413), so anything larger is not its answer.
MAX_ANSWER_BYTES = 9 * 1024 * 1024
MAX_ERROR_BYTES = 64 * 1024
# After these answers no request is sent with the same key for a while (seconds), in any search:
# repeated refused keys can block the client address for a while. quota_exhausted is held until its
# reset, at most 15 minutes, so a raised allowance is picked up soon.
HOLD_SECONDS = {"unauthorized": 300, "quota_exhausted": 900}
# The connection check asks for the first address of the documentation network TEST-NET-1 with
# HEAD, which the API never counts.
CHECK_ADDRESS = str(ipaddress.ip_network("192.0.2.0/24")[1])

VERDICTS = ("malicious", "suspicious", "known_service", "not_seen")
# The API's test of a globally routable address, block by block: the IANA special purpose
# registries ("Globally Reachable: False"), multicast, and for IPv6 everything outside global
# unicast 2000::/3. The most specific block decides. An address that is not globally routable is
# answered here as the API would answer it, so it costs no request and nothing of the hourly
# address limit. Teredo 2001::/32 and 6to4 2002::/16 stay routable as blocks, the API judges the
# IPv4 address inside them (see canonical()).
SPECIAL_IPV4 = (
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
)
SPECIAL_IPV6 = (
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


def _rules(table):
    """The blocks of a table as (network, routable), most specific first."""
    blocks = [(ipaddress.ip_network(cidr), routable) for cidr, routable in table]
    return sorted(blocks, key=lambda block: block[0].prefixlen, reverse=True)


RULES = {4: _rules(SPECIAL_IPV4), 6: _rules(SPECIAL_IPV6)}
NAT64 = ipaddress.ip_network("64:ff9b::/96")
SIX_TO_FOUR = ipaddress.ip_network("2002::/16")
TEREDO = ipaddress.ip_network("2001::/32")
LOCAL_ANSWER = {
    "verdict": "not_seen",
    "score": 0,
    "reasons": ["not_globally_routable"],
    "earlier_reasons": [],
    "shared_exit": False,
    "valid_until": None,
    "last_seen": None,
    "country": None,
    "asn": None,
    "evidence_url": None,
}

FIELDS = (
    "wtb_verdict",
    "wtb_score",
    "wtb_reasons",
    "wtb_earlier_reasons",
    "wtb_last_seen",
    "wtb_valid_until",
    "wtb_expired",
    "wtb_shared_exit",
    "wtb_country",
    "wtb_asn",
    "wtb_evidence_url",
    "wtb_status",
)
CODE = re.compile(r"[a-z][a-z0-9_]{0,39}")
KEY = re.compile(r"[\x21-\x7e]{1,256}")


class LookupFailed(Exception):
    """A request got no usable answer. Its addresses were not checked."""

    def __init__(self, status, code, message):
        super().__init__(f"{status} {code}: {message}" if status else f"{code}: {message}")
        self.status = status
        self.code = code
        self.message = message

    @property
    def summary(self):
        return f"failed {self.status} {self.code}" if self.status else f"failed {self.code}"


class _CutOff(LookupFailed):
    """The answer ended before the length it announced."""

    def __init__(self):
        super().__init__(200, "bad_response", "the answer was cut off")


def valid_key(key):
    """Whether key can be an API key: printable ASCII without spaces, at most 256 characters."""
    return isinstance(key, str) and bool(KEY.fullmatch(key))


def canonical(value):
    """The address in value as the API looks it up, or None when value is not one address.

    IPv6 is lower case and compressed. An IPv6 address that carries an IPv4 address is that IPv4
    address, as the API answers it: IPv4 mapped ::ffff:0:0/96, NAT64 64:ff9b::/96, 6to4 2002::/16
    and Teredo 2001::/32. A zone id (fe80::1%eth0), a network or a port is not an address.
    """
    if not isinstance(value, str) or len(value) > 45 or "%" in value or "/" in value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.version == 6:
        address = _embedded_ipv4(address) or address
    return str(address)


def _embedded_ipv4(address):
    if address.ipv4_mapped:
        return address.ipv4_mapped
    if address in NAT64:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if address in SIX_TO_FOUR:
        return address.sixtofour
    if address in TEREDO:
        return address.teredo[1]
    return None


def is_local(address):
    """Whether the canonical address is not globally routable, so the API would not look it up."""
    ip = ipaddress.ip_address(address)
    for network, routable in RULES[ip.version]:
        if ip in network:
            return not routable
    return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A redirect is never followed: the API key would go along to the new location.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener():
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=context)
    ).open


class Holds:
    """Keys that got 401 or quota_exhausted, kept in a small file so every search honours them.

    Only a digest of the key is written. A file that cannot be read or written means no hold.
    """

    def __init__(self, path=None, clock=time.time):
        self.path = path
        self._clock = clock
        self._memory = {}

    def now(self):
        return self._clock()

    @staticmethod
    def digest(key):
        return hashlib.sha256(key.encode()).hexdigest()[:32]

    def _load(self):
        if not self.path:
            return dict(self._memory)
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def get(self, key):
        """(status, code, until) of the hold on key, or None."""
        hold = self._load().get(self.digest(key))
        if not (isinstance(hold, list) and len(hold) == 3):
            return None
        status, code, until = hold
        if not isinstance(until, (int, float)) or until <= self._clock():
            return None
        return status, code, until

    def set(self, key, status, code, seconds):
        now = self._clock()
        holds = {d: h for d, h in self._load().items() if isinstance(h, list) and len(h) == 3}
        holds = {d: h for d, h in holds.items() if isinstance(h[2], (int, float)) and h[2] > now}
        holds[self.digest(key)] = [status, code, now + seconds]
        if not self.path:
            self._memory = holds
            return
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(self.path), prefix=".hold-")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(holds, f)
            os.replace(tmp, self.path)
        except OSError:
            pass


class Client:
    def __init__(
        self,
        api_key,
        user_agent,
        batch_size=DEFAULT_BATCH_SIZE,
        base_url=DEFAULT_BASE_URL,
        timeout=TIMEOUT,
        urlopen=None,
        sleep=time.sleep,
        clock=time.monotonic,
        holds=None,
    ):
        # The key never goes over plain http.
        if not base_url.startswith("https://"):
            raise ValueError("the API address must start with https://")
        self._api_key = api_key
        self._user_agent = user_agent
        self.batch_size = max(1, min(int(batch_size), MAX_BATCH_SIZE))
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._urlopen = urlopen or _opener()
        self._sleep = sleep
        self._clock = clock
        self._holds = holds if holds is not None else Holds()
        self._last_request = None
        self.requests = 0

    def lookup(self, addresses):
        """Look up canonical, globally routable addresses in batches.

        Returns (entries, failure): entries maps each address to its checked answer, or to
        {"error": code} for an entry that has no verdict. failure is the LookupFailed that stopped
        the run, or None. Addresses after a failure are not in entries.
        """
        entries = {}
        pending = list(addresses)
        while pending:
            held = self._held()
            if held:
                return entries, held
            batch = pending[: self.batch_size]
            try:
                body, headers = self._post(batch)
            except LookupFailed as err:
                if err.status == 413 and err.code == "batch_too_large" and len(batch) > 1:
                    self.batch_size = _smaller_batch(err.message, len(batch))
                    continue
                return entries, err
            answered = _by_address(body, batch)
            entries.update(answered)
            pending = pending[len(batch) :]
            exhausted = any(e.get("error") == "quota_exhausted" for e in answered.values())
            if exhausted:
                # The allowance ran out partway through this batch: the next one would be refused.
                # Held until the reset the API names, at most 15 minutes.
                seconds = _until_reset(headers, self._holds.now())
                self._holds.set(self._api_key, 429, "quota_exhausted", seconds)
            if pending and exhausted:
                return entries, LookupFailed(
                    429, "quota_exhausted", "the lookup allowance ran out during the search"
                )
        return entries, None

    def check(self):
        """HEAD /v1/ip/<documentation address>: tests the key without using the allowance.

        Returns the response headers of a 200. Raises LookupFailed otherwise.
        """
        held = self._held(codes=("unauthorized",))
        if held:
            raise held
        url = f"{self._base}/v1/ip/{CHECK_ADDRESS}"
        request = urllib.request.Request(url, headers=self._headers(), method="HEAD")
        self._pace()
        try:
            with self._urlopen(request, timeout=self._timeout) as response:
                return response.headers
        except urllib.error.HTTPError as err:
            raise self._refused(err, b"") from None
        except (urllib.error.URLError, OSError, http.client.HTTPException) as err:
            raise _network_failure(err) from None

    def _held(self, codes=("unauthorized", "quota_exhausted")):
        hold = self._holds.get(self._api_key)
        if hold and hold[1] in codes:
            status, code, until = hold
            when = datetime.fromtimestamp(until, UTC).strftime("%H:%M:%S UTC")
            return LookupFailed(
                status, code, f"answer to an earlier request with this key, no request until {when}"
            )
        return None

    def _headers(self):
        return {
            "X-API-Key": self._api_key,
            "User-Agent": self._user_agent,
            "Accept": "application/json",
        }

    def _post(self, batch):
        data = json.dumps({"ips": batch}).encode()
        headers = self._headers()
        headers["Content-Type"] = "application/json"
        # The same key lets a retry be answered again without counting twice.
        headers["Idempotency-Key"] = uuid.uuid4().hex
        for attempt in (1, 2):
            self._pace()
            request = urllib.request.Request(
                self._base + "/v1/ip", data=data, headers=headers, method="POST"
            )
            deadline = self._clock() + 2 * self._timeout
            try:
                with self._urlopen(request, timeout=self._timeout) as response:
                    raw = _read(response, MAX_ANSWER_BYTES, deadline, self._clock)
                    headers = response.headers
                return _batch_answer(raw), headers
            except (_CutOff, http.client.IncompleteRead):
                # The API counted the batch already: the same Idempotency-Key replays it uncounted.
                if attempt == 1:
                    continue
                raise _CutOff() from None
            except urllib.error.HTTPError as err:
                try:
                    raw = _read(err, MAX_ERROR_BYTES, deadline, self._clock)
                except (LookupFailed, OSError, http.client.HTTPException):
                    raw = b""
                failure = self._refused(err, raw)
                wait = _retry_after(err.headers)
                if attempt == 1 and _retry(err.code, failure.code, wait):
                    self._sleep(wait or 1)
                    continue
                raise failure from None
            except (urllib.error.URLError, OSError, http.client.HTTPException) as err:
                failure = _network_failure(err)
                if attempt == 1 and failure.code != "tls":
                    continue
                raise failure from None

    def _refused(self, err, raw):
        """The LookupFailed for an HTTP error answer. Holds the key after 401 or quota_exhausted."""
        status = err.code
        if 300 <= status < 400:
            return LookupFailed(status, "redirect", "redirect not followed")
        code, message = _error(raw, status)
        if status == 401:
            self._holds.set(self._api_key, status, code, HOLD_SECONDS["unauthorized"])
        elif status == 429 and code == "quota_exhausted":
            wait = _retry_after(err.headers) or HOLD_SECONDS["quota_exhausted"]
            seconds = min(max(wait, 1), HOLD_SECONDS["quota_exhausted"])
            self._holds.set(self._api_key, status, code, seconds)
        return LookupFailed(status, code, message)

    def _pace(self):
        now = self._clock()
        if self._last_request is not None and now - self._last_request < MIN_INTERVAL:
            self._sleep(MIN_INTERVAL - (now - self._last_request))
        self._last_request = self._clock()
        self.requests += 1


def _retry(status, code, wait):
    """Whether a refused request is sent once more, after wait seconds."""
    if status == 429 and code == "rate_limited":
        return (wait or 1) <= MAX_RETRY_WAIT
    # A server error without Retry-After (502, 504, a CDN error page) asks for a long backoff.
    if status >= 500 and wait is not None:
        return wait <= MAX_RETRY_WAIT
    return False


def _network_failure(err):
    reason = getattr(err, "reason", err)
    if isinstance(reason, ssl.SSLCertVerificationError):
        return LookupFailed(None, "tls", "the API certificate could not be verified")
    if isinstance(reason, (TimeoutError, ssl.SSLError)) or "timed out" in str(reason):
        return LookupFailed(None, "network", "no answer in time")
    return LookupFailed(None, "network", type(reason).__name__)


def _read(response, limit, deadline, clock):
    """The body, at most limit bytes, read before the deadline."""
    length = response.headers.get("Content-Length") if response.headers else None
    if length and length.isdigit() and int(length) > limit:
        raise LookupFailed(200, "bad_response", "the answer is too large")
    read = getattr(response, "read1", None) or response.read
    body = bytearray()
    while True:
        chunk = read(65536)
        if not chunk:
            if length and length.isdigit() and len(body) < int(length):
                raise _CutOff()
            return bytes(body)
        body += chunk
        if len(body) > limit:
            raise LookupFailed(200, "bad_response", "the answer is too large")
        if clock() > deadline:
            raise LookupFailed(None, "network", "no answer in time")


def _batch_answer(raw):
    try:
        body = json.loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise LookupFailed(200, "bad_response", "the answer is not JSON") from None
    if not isinstance(body, dict) or not isinstance(body.get("results"), list):
        raise LookupFailed(200, "bad_response", "the answer has no results")
    for name in ("errors", "duplicates"):
        if not isinstance(body.get(name, []), list):
            raise LookupFailed(200, "bad_response", f"the answer's {name} is not a list")
    return body


def _by_address(body, batch):
    """Each address of the batch that the answer names, mapped to its checked entry.

    Results name the address as sent in input, or in ip when the API writes it the same way.
    Invalid entries and repeats name it by their index in the batch.
    """
    sent = set(batch)
    entries, by_ip = {}, {}
    for result in body["results"]:
        if not isinstance(result, dict):
            continue
        name = result.get("input", result.get("ip"))
        if not isinstance(name, str) or name not in sent:
            continue
        entry = checked(result)
        entries[name] = entry
        if isinstance(result.get("ip"), str):
            by_ip[result["ip"]] = entry
    for item in body.get("errors", []):
        address = _at(batch, item)
        if address:
            error = item.get("error")
            entries[address] = {"error": error if _is_code(error) else "invalid_ip"}
    for item in body.get("duplicates", []):
        address = _at(batch, item)
        if address and isinstance(item.get("ip"), str) and item["ip"] in by_ip:
            entries.setdefault(address, by_ip[item["ip"]])
    return entries


def _at(batch, item):
    if not isinstance(item, dict):
        return None
    index = item.get("index")
    if isinstance(index, int) and not isinstance(index, bool) and 0 <= index < len(batch):
        return batch[index]
    return None


def _is_code(value):
    return isinstance(value, str) and bool(CODE.fullmatch(value))


def _is_time(value):
    if not isinstance(value, str):
        return False
    try:
        return _time(value).tzinfo is not None
    except ValueError:
        return False


def _is_text_list(value):
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_int_or_none(value):
    return value is None or _is_int(value)


def checked(entry):
    """The entry when every field the command reads has the documented type.

    A refused entry becomes {"error": code}, and a malformed one {"error": "bad_response"}: either
    way the address has no verdict.
    """
    if "verdict" not in entry:
        error = entry.get("error")
        return {"error": error if _is_code(error) else "bad_response"}
    verdict = entry["verdict"]
    asn = entry.get("asn")
    valid_until = entry.get("valid_until")
    tests = (
        verdict in VERDICTS,
        _is_int(entry.get("score")) and 0 <= entry["score"] <= 100,
        _is_text_list(entry.get("reasons")),
        _is_text_list(entry.get("earlier_reasons", [])),
        valid_until is None or _is_time(valid_until),
        # A malicious or suspicious verdict always says until when it holds.
        valid_until is not None or verdict not in ("malicious", "suspicious"),
        entry.get("last_seen") is None or _is_time(entry["last_seen"]),
        isinstance(entry.get("shared_exit", False), bool),
        entry.get("country") is None or isinstance(entry["country"], str),
        asn is None or (isinstance(asn, dict) and _is_int_or_none(asn.get("number"))),
        entry.get("evidence_url") is None
        or (
            isinstance(entry["evidence_url"], str) and entry["evidence_url"].startswith("https://")
        ),
    )
    if not all(tests):
        return {"error": "bad_response"}
    return entry


def _error(raw, status):
    """(code, message) of an error answer. A body that is not JSON gets a code by status."""
    try:
        body = json.loads(raw) if raw else None
    except (ValueError, UnicodeDecodeError, RecursionError):
        body = None
    code = message = None
    if isinstance(body, dict):
        code = body.get("code") or body.get("error")
        message = body.get("message")
    if not _is_code(code):
        code = {401: "unauthorized", 403: "forbidden", 429: "rate_limited"}.get(status)
        code = code or ("unavailable" if status >= 500 else "refused")
    message = message if isinstance(message, str) else "no JSON answer"
    return code, message[:300]


def _retry_after(headers):
    """Seconds of Retry-After, or None when absent or not a number."""
    value = headers.get("Retry-After") if headers else None
    try:
        return max(int(value), 0) if value is not None else None
    except ValueError:
        return None


def _until_reset(headers, now):
    """Seconds until the allowance reset in X-RateLimit-Reset, between 1 and 15 minutes."""
    value = headers.get("X-RateLimit-Reset") if headers else None
    if not (isinstance(value, str) and value.isdigit()):
        return HOLD_SECONDS["quota_exhausted"]
    return min(max(int(value) - now, 1), HOLD_SECONDS["quota_exhausted"])


def _smaller_batch(message, size):
    """The batch size after a 413: the number the API names when smaller, else half."""
    match = re.search(r"at most (\d+)", message or "")
    if match and 0 < int(match.group(1)) < size:
        return int(match.group(1))
    return max(1, size // 2)


def _time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def fields(entry, now=None):
    """Event fields for one entry. Only an answered entry carries a verdict."""
    if "verdict" not in entry:
        return {"wtb_status": entry.get("error") or "not_answered"}
    now = now or datetime.now(UTC)
    valid_until = entry.get("valid_until")
    asn = entry.get("asn") or {}
    return {
        "wtb_verdict": entry["verdict"],
        "wtb_score": entry["score"],
        "wtb_reasons": entry["reasons"],
        "wtb_earlier_reasons": entry.get("earlier_reasons") or [],
        "wtb_last_seen": entry.get("last_seen"),
        "wtb_valid_until": valid_until,
        "wtb_expired": None if valid_until is None else _bool(_time(valid_until) <= now),
        "wtb_shared_exit": _bool(entry.get("shared_exit")),
        "wtb_country": entry.get("country"),
        "wtb_asn": asn.get("number"),
        "wtb_evidence_url": entry.get("evidence_url"),
        "wtb_status": "ok",
    }


def _bool(value):
    return "true" if value else "false"
