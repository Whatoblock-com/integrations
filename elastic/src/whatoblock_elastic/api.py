"""Client for the whatoblock IP Intelligence API (https://whatoblock.com/documentation/ip-lookup-api)."""

import json
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime

import requests

from . import __version__
from .addresses import canonical

log = logging.getLogger("whatoblock_elastic")

API_URL = "https://api.whatoblock.com"
# The smallest plan's addresses per request. Larger plans can raise it up to MAX_BATCH_SIZE; a
# batch over the plan's limit is refused with 413 batch_too_large and sent again in smaller parts.
BATCH_SIZE = 50
MAX_BATCH_SIZE = 1000
# A rate limit or a busy moment is waited out once, when the API asks for this many seconds or less.
MAX_RETRY_AFTER = 60
# A server error without Retry-After (502, 504, a CDN error page) is tried once more after this.
BACKOFF = 30
# The API answers within 20 seconds, or sends its own 503.
TIMEOUT = 60
# The API refuses to send an answer over 8 MiB (413), so anything larger is not its answer.
MAX_ANSWER_BYTES = 9 * 1024 * 1024
MAX_ERROR_BYTES = 64 * 1024
VERDICTS = ("malicious", "suspicious", "known_service", "not_seen")
CODE = re.compile(r"[a-z][a-z0-9_]{0,39}")


class ApiError(Exception):
    def __init__(self, status, code, message=""):
        super().__init__(f"{status} {code}: {message}" if message else f"{status} {code}")
        self.status = status
        self.code = code
        self.message = message


class _CutOff(Exception):
    """The answer ended before its end: the connection dropped or the length did not match."""


@dataclass
class Lookup:
    """Answers by the address as sent, and the addresses not checked with the reason."""

    answers: dict = field(default_factory=dict)
    unchecked: dict = field(default_factory=dict)


class Client:
    def __init__(self, api_key, url=API_URL, batch_size=BATCH_SIZE, timeout=TIMEOUT, session=None):
        if not valid_batch_size(batch_size):
            raise ValueError(f"batch_size must be a whole number from 1 to {MAX_BATCH_SIZE}")
        self.url = url.rstrip("/")
        self.batch_size = batch_size
        self.timeout = timeout
        self.session = session or requests.Session()
        self.session.headers.update(
            {
                "X-API-Key": api_key,
                "User-Agent": f"whatoblock-elastic/{__version__}",
                "Accept": "application/json",
            }
        )

    def lookup(self, addresses):
        """Look up addresses in batches, as one Lookup. See batches()."""
        result = Lookup()
        for part in self.batches(addresses):
            result.answers.update(part.answers)
            result.unchecked.update(part.unchecked)
        return result

    def batches(self, addresses):
        """Look up addresses in batches and yield one Lookup per batch, as it is answered.

        Never raises: an address that could not be checked is in `unchecked` with the reason, so
        the caller can keep what it held before instead of treating it as clean. The batches
        answered before a failure are yielded first, so the caller can keep them. After 401,
        quota_exhausted or another failure of a whole batch, the remaining batches are not sent.
        """
        pending, odd = [], {}
        for value in addresses:
            if isinstance(value, str):
                pending.append(value)
            else:
                odd[repr(value)] = "invalid_ip"
        pending = list(dict.fromkeys(pending))
        if odd:
            yield Lookup(unchecked=odd)
        while pending:
            batch = pending[: self.batch_size]
            try:
                body = self._post(batch)
                part = _by_address(body, batch)
            except ApiError as e:
                if e.status == 413 and e.code == "batch_too_large" and len(batch) > 1:
                    # Not counted: the same addresses go again in smaller batches.
                    self.batch_size = _smaller_batch(e.message, len(batch))
                    continue
                yield Lookup(unchecked=dict.fromkeys(pending, e.code))
                return
            except Exception as e:  # the run goes on with what it has
                log.error("lookup failed: %s", type(e).__name__)
                yield Lookup(unchecked=dict.fromkeys(pending, "client_error"))
                return
            pending = pending[len(batch) :]
            yield part
            if pending and "quota_exhausted" in part.unchecked.values():
                # The allowance ran out partway through this batch: the next one would be refused.
                yield Lookup(unchecked=dict.fromkeys(pending, "quota_exhausted"))
                return

    def _post(self, ips):
        # Every try of a batch carries the same key, so a batch answered but lost on the way is
        # answered again without counting twice.
        headers = {"Idempotency-Key": uuid.uuid4().hex, "Content-Type": "application/json"}
        data = json.dumps({"ips": ips}).encode()
        for attempt in (1, 2):
            last = attempt == 2
            deadline = time.monotonic() + 2 * self.timeout
            try:
                # Redirects are never followed: requests would send X-API-Key along to the new
                # location.
                response = self.session.post(
                    f"{self.url}/v1/ip",
                    data=data,
                    headers=headers,
                    timeout=self.timeout,
                    allow_redirects=False,
                    stream=True,
                )
            except requests.Timeout as e:
                if last:
                    raise ApiError(0, "timeout", "no answer in time") from e
                continue
            except requests.ConnectionError as e:
                if last or isinstance(e, requests.exceptions.SSLError):
                    raise ApiError(0, "connection_failed", type(e).__name__) from e
                continue
            except requests.RequestException as e:
                raise ApiError(0, "connection_failed", type(e).__name__) from e
            with response:
                status = response.status_code
                if 300 <= status < 400:
                    raise ApiError(status, "redirect", "redirect not followed")
                if status == 200:
                    try:
                        raw = _read(response, MAX_ANSWER_BYTES, deadline)
                    except (_CutOff, requests.RequestException) as e:
                        # Counted already when the API sent it: the same key replays it uncounted.
                        if last:
                            raise ApiError(
                                200, "incomplete_answer", "the answer ended early"
                            ) from e
                        continue
                    try:
                        return _batch_body(raw)
                    except ApiError:
                        # A body cut where no length tells is no JSON either: replay it once.
                        if last:
                            raise
                        continue
                try:
                    raw = _read(response, MAX_ERROR_BYTES, deadline)
                except (ApiError, _CutOff, requests.RequestException):
                    raw = b""
            code, message = _error(raw, status)
            wait = _retry_after(response.headers)
            if not last and _retry(status, code, wait):
                time.sleep(BACKOFF if wait is None and status >= 500 else max(wait or 0, 1))
                continue
            raise ApiError(status, code, message)
        raise ApiError(0, "connection_failed", "no answer")  # not reached


def valid_batch_size(value):
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAX_BATCH_SIZE


def _read(response, limit, deadline):
    """The body, at most limit bytes, read before the deadline. _CutOff when it ends early."""
    length = response.headers.get("Content-Length")
    length = int(length) if length and length.isdigit() else None
    if length is not None and length > limit:
        raise ApiError(response.status_code, "bad_response", "the answer is too large")
    body = bytearray()
    for chunk in response.iter_content(chunk_size=65536):
        body += chunk
        if len(body) > limit:
            raise ApiError(response.status_code, "bad_response", "the answer is too large")
        if time.monotonic() > deadline:
            raise ApiError(0, "timeout", "no answer in time")
    if length is not None:
        # Bytes as they came over the wire, before any gzip decoding.
        try:
            received = response.raw.tell()
        except (AttributeError, OSError, ValueError):
            received = None
        if isinstance(received, int) and received < length:
            raise _CutOff()
    return bytes(body)


def _batch_body(raw):
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        raise ApiError(200, "bad_response", "the answer is not JSON") from None
    if not isinstance(body, dict) or not isinstance(body.get("results"), list):
        raise ApiError(200, "bad_response", "the answer has no results")
    for name in ("errors", "duplicates"):
        if not isinstance(body.get(name, []), list):
            raise ApiError(200, "bad_response", f"the answer's {name} is not a list")
    return body


def _by_address(body, batch):
    """The Lookup of one batch answer.

    Results name the address as sent in input, or in ip when the API writes it the same way.
    Invalid entries and repeats name it by their index in the batch. An address of the batch
    that the answer does not name was not checked.
    """
    sent = set(batch)
    result, by_ip = Lookup(), {}
    for entry in body["results"]:
        if not isinstance(entry, dict):
            continue
        name = entry.get("input", entry.get("ip"))
        if not isinstance(name, str) or name not in sent:
            continue
        if "verdict" in entry:
            if checked(entry):
                result.answers[name] = entry
                by_ip[entry["ip"]] = entry
            else:
                result.unchecked[name] = "bad_response"
        else:
            error = entry.get("error")
            result.unchecked[name] = error if _is_code(error) else "bad_response"
    for item in body.get("errors", []):
        address = _at(batch, item)
        if address:
            error = item.get("error")
            result.unchecked[address] = error if _is_code(error) else "invalid_ip"
    for item in body.get("duplicates", []):
        address = _at(batch, item)
        if address and isinstance(item.get("ip"), str) and item["ip"] in by_ip:
            result.answers.setdefault(address, by_ip[item["ip"]])
    for address in batch:
        if address not in result.answers and address not in result.unchecked:
            result.unchecked[address] = "not_answered"
    return result


def checked(entry):
    """Whether an answer has the fields that decide what is written, with the documented types."""
    if not isinstance(entry, dict):
        return False
    verdict = entry.get("verdict")
    valid_until = entry.get("valid_until")
    tests = (
        isinstance(entry.get("ip"), str) and canonical(entry["ip"]) is not None,
        isinstance(verdict, str) and verdict in VERDICTS,
        _is_int(entry.get("score")) and 0 <= entry["score"] <= 100,
        _is_text_list(entry.get("reasons")),
        entry.get("earlier_reasons") is None or _is_text_list(entry["earlier_reasons"]),
        valid_until is None or is_time(valid_until),
        # A malicious or suspicious verdict always says until when it holds.
        valid_until is not None or verdict not in ("malicious", "suspicious"),
    )
    return all(tests)


def is_time(value):
    """Whether value is an ISO 8601 time with a time zone."""
    if not isinstance(value, str):
        return False
    try:
        return parse_time(value).tzinfo is not None
    except ValueError:
        return False


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _at(batch, item):
    if not isinstance(item, dict):
        return None
    index = item.get("index")
    if _is_int(index) and 0 <= index < len(batch):
        return batch[index]
    return None


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_text_list(value):
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _is_code(value):
    return isinstance(value, str) and bool(CODE.fullmatch(value))


def _error(raw, status):
    """(code, message) of an error answer. A body that is not a JSON error gets a code by status."""
    try:
        body = json.loads(raw) if raw else None
    except (ValueError, RecursionError):
        body = None
    code = message = None
    if isinstance(body, dict):
        code = body.get("code") or body.get("error")
        message = body.get("message")
    if not _is_code(code):
        code = {401: "unauthorized", 403: "forbidden", 429: "rate_limited"}.get(status)
        code = code or ("unavailable" if status >= 500 else "http_error")
    message = message if isinstance(message, str) else ""
    return code, message[:300]


def _retry(status, code, wait):
    """Whether a refused batch is sent once more."""
    if status == 429:
        return code == "rate_limited" and (wait or 1) <= MAX_RETRY_AFTER
    if status >= 500:
        return wait is None or wait <= MAX_RETRY_AFTER
    return False


def _retry_after(headers):
    """Seconds of Retry-After, or None when absent or not a whole number."""
    value = headers.get("Retry-After") if headers else None
    try:
        return max(int(value), 0) if value is not None else None
    except ValueError:
        return None


def _smaller_batch(message, size):
    """The batch size after a 413: the number the API names when smaller, else half."""
    match = re.search(r"at most (\d+)", message or "")
    if match and 0 < int(match.group(1)) < size:
        return int(match.group(1))
    return max(1, size // 2)
