"""Client for the whatoblock IP Intelligence API, single address lookups."""

import time
from datetime import datetime

import requests

DEFAULT_BASE_URL = "https://api.whatoblock.com"
VERDICTS = {"malicious", "suspicious", "known_service", "not_seen"}
MAX_RETRY_WAIT = 60


class WhatoblockError(Exception):
    """The API gave no usable answer, so the address was not checked."""

    def __init__(self, message, status=None, code=None):
        super().__init__(message)
        self.status = status
        self.code = code


class WhatoblockClient:
    def __init__(
        self,
        api_key,
        user_agent,
        base_url=DEFAULT_BASE_URL,
        timeout=30,
        session=None,
        sleep=time.sleep,
    ):
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._sleep = sleep
        self._session = session or requests.Session()
        self._session.headers.update(
            {
                "X-API-Key": api_key,
                "Accept": "application/json",
                "User-Agent": user_agent,
            }
        )

    def lookup(self, ip):
        """Return the answer for one address, or raise WhatoblockError."""
        url = f"{self._base_url}/v1/ip/{ip}"
        for attempt in (1, 2):
            try:
                response = self._session.get(url, timeout=self._timeout)
            except requests.RequestException as err:
                # A reused connection can drop before the answer arrives. A GET is safe to resend.
                if attempt == 1:
                    continue
                raise WhatoblockError(_unreachable(err, self._timeout)) from err

            if response.status_code == 200:
                return _answer(response)

            code, message = _error(response)
            wait = _retry_after(response)
            retryable = (response.status_code == 429 and code == "rate_limited") or (
                response.status_code == 503
            )
            if attempt == 1 and retryable and wait <= MAX_RETRY_WAIT:
                self._sleep(wait)
                continue
            status = f"{response.status_code} {code}" if code else str(response.status_code)
            raise WhatoblockError(
                f"whatoblock API answered {status}: {message}",
                status=response.status_code,
                code=code,
            )


def _answer(response):
    try:
        body = response.json()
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
    for field in ("first_seen", "last_seen", "valid_until"):
        try:
            if body.get(field) is not None:
                _aware_time(body[field])
        except (AttributeError, TypeError, ValueError):
            unexpected.append(field)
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
        or not all(isinstance(sample, dict) for sample in c2.get("samples") or [])
    ):
        unexpected.append("c2")
    return unexpected


def _error(response):
    try:
        body = response.json()
    except ValueError:
        return None, "no JSON body"
    if not isinstance(body, dict):
        return None, "no JSON body"
    return body.get("code") or body.get("error"), body.get("message", "")


def _unreachable(err, timeout):
    # Without retries urllib3 reports a read timeout as a ConnectionError around ReadTimeoutError.
    reason = getattr(err.args[0], "reason", None) if err.args else None
    if isinstance(err, requests.Timeout) or type(reason).__name__ == "ReadTimeoutError":
        return f"whatoblock API did not answer within {timeout} seconds"
    return f"whatoblock API not reachable: {type(err).__name__}"


def _retry_after(response):
    try:
        return max(int(response.headers.get("Retry-After", "1")), 1)
    except ValueError:
        return 1
