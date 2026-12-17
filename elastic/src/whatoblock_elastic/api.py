"""Client for the whatoblock IP Intelligence API (https://whatoblock.com/documentation/ip-lookup-api)."""

import time
import uuid
from dataclasses import dataclass, field

import requests

from . import __version__

API_URL = "https://api.whatoblock.com"
# The smallest plan's addresses per request. Larger plans can raise it; a batch over the plan's
# limit is refused with 413 batch_too_large.
BATCH_SIZE = 50
MAX_RETRY_AFTER = 60


class ApiError(Exception):
    def __init__(self, status, code, message=""):
        super().__init__(f"{status} {code}: {message}" if message else f"{status} {code}")
        self.status = status
        self.code = code


@dataclass
class Lookup:
    """Answers by the address as sent, and the addresses not checked with the reason."""

    answers: dict = field(default_factory=dict)
    unchecked: dict = field(default_factory=dict)


class Client:
    def __init__(self, api_key, url=API_URL, batch_size=BATCH_SIZE, timeout=60, session=None):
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
        """Look up addresses in batches.

        Never raises for an API failure: the addresses it could not check are returned in
        `unchecked`, so the caller can keep what it held before instead of treating them as clean.
        After a request fails, the remaining batches are not sent.
        """
        result = Lookup()
        addresses = list(dict.fromkeys(addresses))
        for start in range(0, len(addresses), self.batch_size):
            chunk = addresses[start : start + self.batch_size]
            try:
                body = self._post(chunk)
            except ApiError as e:
                result.unchecked.update(dict.fromkeys(addresses[start:], e.code))
                break
            for entry in body["results"]:
                sent = entry.get("input", entry["ip"])
                if entry.get("verdict"):
                    result.answers[sent] = entry
                else:
                    result.unchecked[sent] = entry.get("error", "unknown")
            for entry in body["errors"]:
                result.unchecked[entry["input"]] = entry["error"]
        return result

    def _post(self, ips):
        # The retry carries the same key, so a batch answered but lost on the way counts once.
        headers = {"Idempotency-Key": uuid.uuid4().hex}
        for attempt in range(2):
            try:
                r = self.session.post(
                    f"{self.url}/v1/ip", json={"ips": ips}, headers=headers, timeout=self.timeout
                )
            except (requests.ConnectionError, requests.Timeout) as e:
                if attempt == 0:
                    continue
                raise ApiError(0, "connection_failed", str(e)) from e
            if r.status_code == 200:
                return r.json()
            code, message = _error(r)
            wait = _retry_after(r)
            retryable = (r.status_code == 429 and code == "rate_limited") or r.status_code == 503
            if attempt == 0 and retryable and wait is not None and wait <= MAX_RETRY_AFTER:
                time.sleep(wait)
                continue
            raise ApiError(r.status_code, code, message)


def _error(response):
    try:
        body = response.json()
        return body.get("code") or body.get("error") or "http_error", body.get("message", "")
    except ValueError:
        return "http_error", ""


def _retry_after(response):
    try:
        return int(response.headers["Retry-After"])
    except (KeyError, ValueError):
        return None
