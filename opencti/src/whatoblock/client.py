"""Client for the whatoblock IP Intelligence API, single address lookups."""

import time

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
                raise WhatoblockError(
                    f"whatoblock API not reachable: {type(err).__name__}"
                ) from err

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
            raise WhatoblockError(
                f"whatoblock API answered {response.status_code} {code}: {message}",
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
    return body


def _error(response):
    try:
        body = response.json()
    except ValueError:
        return None, "no JSON body"
    if not isinstance(body, dict):
        return None, "no JSON body"
    return body.get("code") or body.get("error"), body.get("message", "")


def _retry_after(response):
    try:
        return max(int(response.headers.get("Retry-After", "1")), 1)
    except ValueError:
        return 1
