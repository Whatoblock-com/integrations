"""Client for the whatoblock IP Intelligence API, single address lookups."""

import hashlib
import ipaddress
import json
import threading
import time
import uuid
from datetime import datetime

import requests
from urllib3.util import parse_url

DEFAULT_BASE_URL = "https://api.whatoblock.com"
VERDICTS = {"malicious", "suspicious", "known_service", "not_seen"}
MAX_RETRY_WAIT = 60
# An answer for one address is a few kilobytes: a longer body is not read.
MAX_BODY_BYTES = 1024 * 1024
# After a refused key no request is sent with it for a while (seconds): repeated refused keys can
# block the client address for a while, and automatic enrichment sends one lookup per new address.
# quota_exhausted, and rate_limited with a Retry-After over MAX_RETRY_WAIT (the hourly limit), are
# held for that long, at most 15 minutes, so a raised limit is seen soon.
HOLD_UNAUTHORIZED = 300
HOLD_QUOTA_MAX = 900
# For the whole process, by SHA-256 of the key: (monotonic time until which no request is sent,
# the error the API gave).
_held_keys = {}
_held_keys_lock = threading.Lock()


class WhatoblockError(Exception):
    """The API gave no usable answer, so the address was not checked."""

    def __init__(self, message, status=None, code=None):
        super().__init__(message)
        self.status = status
        self.code = code


class WhatoblockClient:
    """Client for `GET /v1/ip/{ip}`. The API key goes in the `X-API-Key` header.

    Redirects are not followed: requests would send the header to the new location, also on
    another host.
    """

    def __init__(
        self,
        api_key,
        user_agent,
        base_url=DEFAULT_BASE_URL,
        timeout=30,
        session=None,
        sleep=time.sleep,
        clock=time.monotonic,
    ):
        if not _https_or_loopback(base_url):
            raise ValueError(
                "WHATOBLOCK_API_BASE_URL must use https, without user info or a backslash: the "
                "API key would otherwise be sent in clear text or to another host"
            )
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._sleep = sleep
        self._clock = clock
        self._key_digest = hashlib.sha256(api_key.encode()).hexdigest()
        self._session = session or requests.Session()
        self._session.headers.update(
            {
                "X-API-Key": api_key,
                "Accept": "application/json",
                "User-Agent": user_agent,
            }
        )

    def lookup(self, ip):
        """Return the answer for one address, or raise WhatoblockError.

        Nothing is sent while the key is held after a refusal. Every attempt carries the same
        Idempotency-Key, so a lookup the API counted before a retry is not counted again.
        """
        self._check_hold()
        url = f"{self._base_url}/v1/ip/{ip}"
        headers = {"Idempotency-Key": uuid.uuid4().hex}
        for attempt in (1, 2):
            try:
                response = self._session.get(
                    url,
                    headers=headers,
                    timeout=self._timeout,
                    allow_redirects=False,
                    stream=True,
                )
                body = _read_body(response)
            except requests.RequestException as err:
                # Resent once only when the connection could not be opened. After a read timeout
                # or a connection dropped once the request was sent, the API may have counted the
                # lookup.
                if attempt == 1 and _resendable(err):
                    continue
                raise WhatoblockError(_unreachable(err, self._timeout)) from err

            if response.status_code == 200:
                return _answer(body)
            if 300 <= response.status_code < 400:
                raise WhatoblockError(
                    f"whatoblock API answered {response.status_code}, a redirect, not followed: "
                    "check WHATOBLOCK_API_BASE_URL",
                    status=response.status_code,
                )

            code, message = _error(body)
            retry_after = _retry_after(response)
            rate_limited = response.status_code == 429 and code == "rate_limited"
            # rate_limited without Retry-After waits 1 s, a 5xx without Retry-After (an error page
            # in front of the API) is not retried.
            wait = (retry_after or 1) if rate_limited else retry_after
            retryable = rate_limited or (response.status_code == 503 and retry_after is not None)
            if attempt == 1 and retryable and wait and wait <= MAX_RETRY_WAIT:
                self._sleep(wait)
                continue
            status = f"{response.status_code} {code}" if code else str(response.status_code)
            error = WhatoblockError(
                f"whatoblock API answered {status}: {message}",
                status=response.status_code,
                code=code,
            )
            self._hold(error, retry_after or 1)
            raise error

    def _check_hold(self):
        with _held_keys_lock:
            until, error = _held_keys.get(self._key_digest, (0.0, None))
        if error is not None and until > self._clock():
            raise WhatoblockError(
                f"{error} (answer to an earlier lookup with this key, no request sent)",
                status=error.status,
                code=error.code,
            )

    def _hold(self, error, retry_after):
        """Hold the key after a 401, or a 429 that asks for a long wait."""
        if error.status == 401:
            hold = HOLD_UNAUTHORIZED
        elif error.status == 429 and (
            error.code == "quota_exhausted"
            or (error.code == "rate_limited" and retry_after > MAX_RETRY_WAIT)
        ):
            hold = min(retry_after, HOLD_QUOTA_MAX)
        else:
            return
        with _held_keys_lock:
            _held_keys[self._key_digest] = (self._clock() + hold, error)


def _https_or_loopback(url):
    """https, or plain http to this machine only (a local test server).

    The URL is read as urllib3 reads it, the host checked is the host requests connects to. A URL
    with a backslash or user info is refused: parsers read the host of such a URL differently.
    """
    if not isinstance(url, str) or "\\" in url:
        return False
    try:
        parts = parse_url(url)
    except ValueError:
        return False
    if parts.auth is not None:
        return False
    scheme = (parts.scheme or "").lower()
    if scheme == "https":
        return True
    if scheme != "http":
        return False
    host = (parts.host or "").lower().strip("[]")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _read_body(response):
    """The body of the answer, read up to MAX_BODY_BYTES."""
    body = bytearray()
    try:
        for chunk in response.iter_content(chunk_size=64 * 1024):
            body += chunk
            if len(body) > MAX_BODY_BYTES:
                raise WhatoblockError(
                    f"whatoblock API answered {response.status_code} with a body over "
                    f"{MAX_BODY_BYTES} bytes, not read",
                    status=response.status_code,
                )
    finally:
        response.close()
    return bytes(body)


def _json(raw):
    """The body as JSON. Raises ValueError when it is none, or nested too deep to read."""
    try:
        return json.loads(raw.decode("utf-8"))
    except RecursionError as err:
        raise ValueError("JSON nested too deep") from err


def _answer(raw):
    try:
        body = _json(raw)
    except ValueError as err:
        raise WhatoblockError("whatoblock API answered 200 without JSON") from err
    if not isinstance(body, dict) or body.get("verdict") not in VERDICTS:
        raise WhatoblockError("whatoblock API answered 200 without a verdict")
    unexpected = _check_fields(body)
    if unexpected:
        raise WhatoblockError(
            f"whatoblock API answered 200 with unexpected values in: {', '.join(unexpected)}"
        )
    return body


def _aware_time(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("no time zone")
    return parsed


# Hex digests of the sample hashes, by field.
HASH_LENGTHS = {"sha256": 64, "sha1": 40, "md5": 32}
HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _is_hash(value, length):
    return isinstance(value, str) and len(value) == length and set(value) <= HEX_DIGITS


def _sample_ok(sample):
    """A sample is an object whose hashes are hex digests or null."""
    return isinstance(sample, dict) and all(
        sample.get(field) is None or _is_hash(sample[field], length)
        for field, length in HASH_LENGTHS.items()
    )


def _check_fields(body):
    """Check the fields the connector reads, before anything is written. Returns the bad ones.

    The score becomes an int and null lists read as empty.
    """
    unexpected = []
    try:
        score = body.get("score")
        if isinstance(score, bool) or (isinstance(score, float) and not score.is_integer()):
            raise ValueError(score)
        body["score"] = int(score or 0)
    except (TypeError, ValueError):
        unexpected.append("score")
    for field in ("reasons", "earlier_reasons"):
        value = body.get(field)
        if value is None:
            body[field] = []
        elif not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            unexpected.append(field)
    times = {}
    for field in ("first_seen", "last_seen", "valid_until"):
        try:
            if body.get(field) is not None:
                times[field] = _aware_time(body[field])
        except (AttributeError, TypeError, ValueError, OverflowError):
            unexpected.append(field)
    # The indicator is valid from last_seen until valid_until: an answer always ends after it.
    if "last_seen" in times and "valid_until" in times:
        try:
            if times["valid_until"] <= times["last_seen"]:
                unexpected.append("valid_until")
        except OverflowError:
            unexpected.append("valid_until")
    window = body.get("window")
    if window is not None and not isinstance(window, dict):
        unexpected.append("window")
    for field in ("country", "evidence_url"):
        if body.get(field) is not None and not isinstance(body[field], str):
            unexpected.append(field)
    asn = body.get("asn")
    try:
        if asn is not None and asn.get("number") is not None:
            int(asn["number"])
    except (AttributeError, TypeError, ValueError):
        unexpected.append("asn")
    c2 = body.get("c2")
    if c2 is not None and (
        not isinstance(c2, dict)
        or not isinstance(c2.get("samples") or [], list)
        or not all(_sample_ok(sample) for sample in c2.get("samples") or [])
    ):
        unexpected.append("c2")
    return unexpected


def _error(raw):
    try:
        body = _json(raw)
    except ValueError:
        return None, "no JSON body"
    if not isinstance(body, dict):
        return None, "no JSON body"
    return body.get("code") or body.get("error"), body.get("message", "")


def _causes(err):
    """The error and what it wraps: urllib3's errors inside requests' errors."""
    found = []
    pending = [err]
    while pending:
        item = pending.pop()
        if not isinstance(item, BaseException) or item in found:
            continue
        found.append(item)
        pending += [getattr(item, "reason", None), item.__cause__, item.__context__]
        pending += list(item.args)
    return found


def _wraps(err, *names):
    """Whether the error or what it wraps is one of urllib3's errors `names` (or a subclass)."""
    return any(klass.__name__ in names for cause in _causes(err) for klass in type(cause).__mro__)


def _is_read_timeout(err):
    # Without retries urllib3 reports a read timeout as a ConnectionError around a
    # ReadTimeoutError: inside a MaxRetryError before the headers, directly while reading the body.
    return isinstance(err, requests.ReadTimeout) or _wraps(err, "ReadTimeoutError")


def _resendable(err):
    """Whether the connection could not be opened, so the request surely did not reach the API.

    A connect timeout, a refused connection or a name that does not resolve. A connection that
    drops after the request was sent is not resendable: the API may have counted the lookup.
    """
    if isinstance(err, requests.ConnectTimeout):
        return True
    if not isinstance(err, requests.ConnectionError) or _is_read_timeout(err):
        return False
    # NameResolutionError is a NewConnectionError in urllib3 2.
    return _wraps(err, "NewConnectionError", "ConnectTimeoutError")


def _unreachable(err, timeout):
    if isinstance(err, requests.Timeout) or _is_read_timeout(err):
        return f"whatoblock API did not answer within {timeout} seconds"
    return f"whatoblock API not reachable: {type(err).__name__}"


def _retry_after(response):
    """The Retry-After in seconds (at least 1), or None when there is none."""
    try:
        return max(int(response.headers["Retry-After"]), 1)
    except (KeyError, TypeError, ValueError):
        return None
