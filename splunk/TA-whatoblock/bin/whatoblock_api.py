"""Client for the whatoblock IP Intelligence API batch endpoint, standard library only."""

import http.client
import ipaddress
import json
import re
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime

DEFAULT_BASE_URL = "https://api.whatoblock.com"
DEFAULT_BATCH_SIZE = 50
MAX_RETRY_WAIT = 60
MIN_INTERVAL = 1.0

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


class LookupFailed(Exception):
    """A request got no usable answer. Its addresses were not checked."""

    def __init__(self, status, code, message):
        super().__init__(f"{status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message

    @property
    def summary(self):
        return f"failed {self.status} {self.code}" if self.status else f"failed {self.code}"


def is_address(value):
    # A zone id (fe80::1%eth0) parses in Python, but the API refuses it.
    if "%" in value:
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


class Client:
    def __init__(
        self,
        api_key,
        user_agent,
        batch_size=DEFAULT_BATCH_SIZE,
        base_url=DEFAULT_BASE_URL,
        timeout=60,
        urlopen=urllib.request.urlopen,
        sleep=time.sleep,
        clock=time.monotonic,
    ):
        self._api_key = api_key
        self._user_agent = user_agent
        self.batch_size = batch_size
        self._url = base_url.rstrip("/") + "/v1/ip"
        self._timeout = timeout
        self._urlopen = urlopen
        self._sleep = sleep
        self._clock = clock
        self._last_request = None
        self.requests = 0

    def lookup(self, addresses):
        """Look up addresses in batches.

        Returns (entries, failure): entries maps each address as sent to its answer, or to
        {"error": code} for an entry the API refused or found invalid. failure is the
        LookupFailed that stopped the run, or None. Addresses after a failure are not in entries.
        """
        entries = {}
        pending = list(addresses)
        while pending:
            batch = pending[: self.batch_size]
            try:
                body = self._post(batch)
            except LookupFailed as err:
                limit = _batch_limit(err)
                if limit and limit < len(batch):
                    self.batch_size = limit
                    continue
                return entries, err
            entries.update(_by_input(body))
            pending = pending[len(batch) :]
        return entries, None

    def _post(self, batch):
        data = json.dumps({"ips": batch}).encode()
        headers = {
            "X-API-Key": self._api_key,
            "User-Agent": self._user_agent,
            "Accept": "application/json",
            "Content-Type": "application/json",
            # The same key lets a retry be answered again without counting twice.
            "Idempotency-Key": uuid.uuid4().hex,
        }
        for attempt in (1, 2):
            self._pace()
            request = urllib.request.Request(self._url, data=data, headers=headers, method="POST")
            try:
                with self._urlopen(request, timeout=self._timeout) as response:
                    return _batch_answer(response.read())
            except urllib.error.HTTPError as err:
                code, message = _error(err.read())
                wait = _retry_after(err.headers)
                retryable = (err.code == 429 and code == "rate_limited") or err.code == 503
                if attempt == 1 and retryable and wait <= MAX_RETRY_WAIT:
                    self._sleep(wait)
                    continue
                raise LookupFailed(err.code, code, message) from err
            except (urllib.error.URLError, OSError, http.client.HTTPException) as err:
                if attempt == 1:
                    continue
                reason = getattr(err, "reason", err)
                raise LookupFailed(None, "network", str(reason)) from err

    def _pace(self):
        now = self._clock()
        if self._last_request is not None and now - self._last_request < MIN_INTERVAL:
            self._sleep(MIN_INTERVAL - (now - self._last_request))
        self._last_request = self._clock()
        self.requests += 1


def _batch_answer(raw):
    try:
        body = json.loads(raw)
    except ValueError as err:
        raise LookupFailed(200, "invalid_answer", "answer is not JSON") from err
    if not isinstance(body, dict) or not isinstance(body.get("results"), list):
        raise LookupFailed(200, "invalid_answer", "answer has no results")
    return body


def _by_input(body):
    entries, by_ip = {}, {}
    for entry in body["results"]:
        entries[entry.get("input", entry["ip"])] = entry
        by_ip[entry["ip"]] = entry
    for duplicate in body.get("duplicates") or []:
        if duplicate["ip"] in by_ip:
            entries[duplicate["input"]] = by_ip[duplicate["ip"]]
    for invalid in body.get("errors") or []:
        entries[invalid["input"]] = {"error": invalid["error"]}
    return entries


def _error(raw):
    try:
        body = json.loads(raw)
    except ValueError:
        return None, "answer is not JSON"
    if not isinstance(body, dict):
        return None, "answer is not JSON"
    return body.get("code") or body.get("error"), body.get("message", "")


def _retry_after(headers):
    try:
        return max(int(headers.get("Retry-After", "1")), 1)
    except (TypeError, ValueError):
        return 1


def _batch_limit(err):
    if err.status != 413:
        return None
    match = re.search(r"at most (\d+) addresses", err.message or "")
    return int(match.group(1)) if match else None


def _time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def fields(entry, now=None):
    """Event fields for one batch entry. Only an answered entry carries a verdict."""
    if "verdict" not in entry:
        return {"wtb_status": entry.get("error") or "not_answered"}
    now = now or datetime.now(UTC)
    valid_until = _time(entry.get("valid_until"))
    asn = entry.get("asn") or {}
    return {
        "wtb_verdict": entry["verdict"],
        "wtb_score": entry.get("score"),
        "wtb_reasons": entry.get("reasons") or [],
        "wtb_earlier_reasons": entry.get("earlier_reasons") or [],
        "wtb_last_seen": entry.get("last_seen"),
        "wtb_valid_until": entry.get("valid_until"),
        "wtb_expired": None if valid_until is None else _bool(valid_until <= now),
        "wtb_shared_exit": _bool(entry.get("shared_exit")),
        "wtb_country": entry.get("country"),
        "wtb_asn": asn.get("number"),
        "wtb_evidence_url": entry.get("evidence_url"),
        "wtb_status": "ok",
    }


def _bool(value):
    return "true" if value else "false"
