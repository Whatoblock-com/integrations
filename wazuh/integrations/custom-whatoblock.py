# Copyright 2026 whatoblock.com
# SPDX-License-Identifier: Apache-2.0
"""Wazuh integration: look up the source address of an alert in the whatoblock IP Intelligence API.

integratord runs it as: custom-whatoblock <alert file> <api key> <hook url> [debug] [<options file>]
<timeout> <retries>. The result goes back to analysisd as a new event,
{"integration": "whatoblock", "whatoblock": {...}}, and whatoblock_rules.xml turns it into an alert.
A failed lookup is sent as lookup "failed" without a verdict, so an outage never makes an address
look clean.

integratord runs one integration at a time and waits for it, so every alert behind a slow lookup
waits too. A run takes DEADLINE_SECONDS at most, waits and retries included, and after a failure
that the next alerts would meet as well the API is left alone for a while (see PAUSE_SECONDS).
"""

import ipaddress
import json
import os
import sqlite3
import sys
import time
from datetime import datetime, timezone
from socket import AF_UNIX, SOCK_DGRAM, socket

import requests

VERSION = "1.1.0"
WAZUH_PATH = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
LOG_FILE = f"{WAZUH_PATH}/logs/integrations.log"
SOCKET_ADDR = f"{WAZUH_PATH}/queue/sockets/queue"
# Integrations run as the wazuh user, which can write to tmp/ but not to var/.
CACHE_FILE = f"{WAZUH_PATH}/tmp/whatoblock-cache.db"

API_URL = "https://api.whatoblock.com"
FIELDS = ["data.srcip"]
CACHE_SECONDS = 3600
VERDICTS = ("malicious", "suspicious", "known_service", "not_seen")
# A lookup, its retry and any wait for Retry-After end within this time.
DEADLINE_SECONDS = 20
# A Retry-After longer than this is not waited for: the alert is sent as not checked.
MAX_RETRY_AFTER = 3
# After these failures, alerts are sent as not checked without calling the API for this long, or
# for the Retry-After of the answer when it is longer (quota_exhausted: until the reset).
PAUSE_SECONDS = {
    "unauthorized": 60,
    "forbidden": 60,
    "quota_exhausted": 300,
    "rate_limited": 10,
    "unavailable": 30,
    "timeout": 30,
    "connection_failed": 30,
    "bad_response": 30,
}
MAX_PAUSE_SECONDS = 86400

ALERT_INDEX = 1
APIKEY_INDEX = 2
HOOK_URL_INDEX = 3
TIMEOUT_INDEX = 6

debug_enabled = False


class LookupFailed(Exception):
    def __init__(self, code, retry_after=None):
        super().__init__(code)
        self.code = code
        self.retry_after = retry_after


class Cache:
    """Answers kept for an hour, so a burst of alerts from one address costs one lookup."""

    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=10)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS answers (key TEXT PRIMARY KEY, expires REAL, result TEXT)"
        )

    def get(self, key, now):
        row = self.db.execute(
            "SELECT result FROM answers WHERE key = ? AND expires > ?", (key, now)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def put(self, key, result, expires):
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO answers VALUES (?, ?, ?)",
                (key, expires, json.dumps(result)),
            )


def main(args):
    global debug_enabled
    if len(args) < 4:
        log(f"# Error: wrong arguments, {len(args) - 1} given")
        sys.exit(2)
    debug_enabled = len(args) > 4 and args[4] == "debug"
    options = read_options(args)
    timeout = int(args[TIMEOUT_INDEX]) if len(args) > TIMEOUT_INDEX else 10

    with open(args[ALERT_INDEX]) as f:
        alert = json.load(f)
    try:
        cache = Cache(CACHE_FILE)
    except sqlite3.Error as e:
        log(f"# Error: cache unavailable, looking up without it: {e}")
        cache = None

    try:
        api_key = read_api_key(args[APIKEY_INDEX])
    except OSError as e:
        # Sent as not checked, so a key file the wazuh user cannot read shows up as alerts.
        log(f"# Error: cannot read the API key: {e}")
        api_key = None
    event = enrich(
        alert,
        api_key=api_key,
        url=(args[HOOK_URL_INDEX] or API_URL).rstrip("/"),
        fields=options.get("fields") or FIELDS,
        timeout=timeout,
        cache=cache,
    )
    if event:
        send_event(event, alert.get("agent"))


def read_options(args):
    for arg in args[4:]:
        if arg.endswith("options"):
            with open(arg) as f:
                return json.load(f)
    return {}


def read_api_key(value):
    # <api_key>file:/var/ossec/etc/whatoblock.key</api_key> keeps the key out of ossec.conf and
    # out of the process list, where integratord puts the api_key value.
    if value.startswith("file:"):
        with open(value[5:]) as f:
            return f.read().strip()
    return value


def enrich(alert, api_key, url, fields, timeout, cache, now=None):
    """The event to send back for this alert, or None when there is nothing to look up."""
    now = now or time.time()
    if (alert.get("data") or {}).get("integration") == "whatoblock":
        return None
    found = find_address(alert, fields)
    if not found:
        debug("# No address in the alert")
        return None
    address, field = found
    ip = ipaddress.ip_address(address)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped  # ::ffff:192.0.2.1 as logged by dual stack services
    if not ip.is_global:
        debug(f"# {address} is not a public address")
        return None
    address = str(ip)

    result = check(address, api_key, url, timeout, cache, now)
    if result["lookup"] == "ok":
        valid_until = result["valid_until"]
        result["expired"] = bool(valid_until) and parse_time(valid_until) <= now
    rule = alert.get("rule") or {}
    result["source"] = {
        "alert_id": alert.get("id"),
        "rule": rule.get("id"),
        "description": rule.get("description"),
        "field": field,
    }
    return {"integration": "whatoblock", "whatoblock": result}


def find_address(alert, fields):
    for field in fields:
        value = alert
        for part in field.split("."):
            value = value.get(part) if isinstance(value, dict) else None
        if isinstance(value, str):
            try:
                ipaddress.ip_address(value)
            except ValueError:
                continue
            return value, field
    return None


def check(address, api_key, url, timeout, cache, now):
    if cache:
        hit = cache.get(address, now)
        if hit is not None:
            return dict(hit, cached=True)
        # A failure every alert would meet, such as used up lookups or a wrong key: say so
        # without asking the API again for every alert. "quota_exhausted" is the key of 1.0.0.
        pause = cache.get("pause", now) or cache.get("quota_exhausted", now)
        if pause is not None:
            debug(f"# Not looking up {address}: paused after {pause.get('error')}")
            error = pause.get("error", "quota_exhausted")
            return {"lookup": "failed", "ip": address, "error": error}
    if not api_key:
        return {"lookup": "failed", "ip": address, "error": "no_api_key"}
    try:
        answer = lookup(address, api_key, url, timeout, time.monotonic() + DEADLINE_SECONDS)
    except LookupFailed as e:
        log(f"# Error: lookup of {address} failed: {e.code}")
        if cache:
            pause = pause_seconds(e)
            if pause:
                cache.put("pause", {"error": e.code}, now + pause)
        return {"lookup": "failed", "ip": address, "error": e.code}
    result = summarise(answer)
    if cache:
        expires = now + CACHE_SECONDS
        if result["valid_until"] and parse_time(result["valid_until"]) > now:
            expires = min(expires, parse_time(result["valid_until"]))
        cache.put(address, result, expires)
    return dict(result, cached=False)


def pause_seconds(failure):
    if failure.code in PAUSE_SECONDS:
        pause = PAUSE_SECONDS[failure.code]
    elif failure.code.startswith("http_5"):
        pause = PAUSE_SECONDS["unavailable"]
    else:
        return 0  # a refusal of this address only, such as invalid_ip
    return min(max(pause, failure.retry_after or 0), MAX_PAUSE_SECONDS)


def lookup(address, api_key, url, timeout, deadline):
    """The answer for one address, one retry at most, all of it before `deadline` (monotonic)."""
    headers = {
        "X-API-Key": api_key,
        "User-Agent": f"whatoblock-wazuh/{VERSION}",
        "Accept": "application/json",
    }
    failure = LookupFailed("timeout")
    for attempt in range(2):
        left = deadline - time.monotonic()
        if left < 1:
            break
        try:
            response = requests.get(
                f"{url}/v1/ip/{address}", headers=headers, timeout=min(timeout, left)
            )
        except requests.Timeout:
            failure = LookupFailed("timeout")
            continue
        except requests.ConnectionError:
            failure = LookupFailed("connection_failed")
            continue
        if response.status_code == 200:
            return valid_answer(response)
        code = error_code(response)
        wait = retry_after(response)
        failure = LookupFailed(code, wait)
        retryable = (response.status_code == 429 and code == "rate_limited") or (
            response.status_code == 503
        )
        if attempt or not retryable or wait is None or wait > MAX_RETRY_AFTER:
            break
        if wait >= deadline - time.monotonic() - 1:
            break
        time.sleep(wait)
    raise failure


def valid_answer(response):
    try:
        answer = response.json()
    except ValueError:
        answer = None
    if (
        not isinstance(answer, dict)
        or answer.get("verdict") not in VERDICTS
        or not answer.get("ip")
    ):
        raise LookupFailed("bad_response")
    try:
        if answer.get("valid_until"):
            parse_time(answer["valid_until"])
    except (TypeError, ValueError):
        raise LookupFailed("bad_response") from None
    return answer


def error_code(response):
    try:
        body = response.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        return f"http_{response.status_code}"
    return body.get("code") or body.get("error") or f"http_{response.status_code}"


def retry_after(response):
    try:
        return int(response.headers["Retry-After"])
    except (KeyError, ValueError):
        return None


def summarise(answer):
    asn = answer.get("asn") or {}
    usage = answer.get("usage") or {}
    return {
        "lookup": "ok",
        "ip": answer["ip"],
        "verdict": answer["verdict"],
        "score": answer.get("score"),
        "reasons": answer.get("reasons") or [],
        "earlier_reasons": answer.get("earlier_reasons") or [],
        "valid_until": answer.get("valid_until"),
        "first_seen": answer.get("first_seen"),
        "last_seen": answer.get("last_seen"),
        "shared_exit": answer.get("shared_exit"),
        "country": answer.get("country"),
        "asn": asn.get("number"),
        "as_name": asn.get("name"),
        "usage": usage.get("type"),
        "tags": [tag["name"] for tag in answer.get("tags") or []][:10],
        "evidence_url": answer.get("evidence_url"),
    }


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def send_event(event, agent):
    if not agent or agent.get("id") == "000":
        message = f"1:whatoblock:{json.dumps(event)}"
    else:
        location = f"[{agent['id']}] ({agent['name']}) {agent.get('ip', 'any')}"
        location = location.replace("|", "||").replace(":", "|:")
        message = f"1:{location}->whatoblock:{json.dumps(event)}"
    debug(f"# Sending {message}")
    sock = socket(AF_UNIX, SOCK_DGRAM)
    try:
        sock.connect(SOCKET_ADDR)
        sock.send(message.encode())
    finally:
        sock.close()


def log(message):
    with open(LOG_FILE, "a") as f:
        f.write(f"{datetime.now(timezone.utc).isoformat()} custom-whatoblock: {message}\n")


def debug(message):
    if debug_enabled:
        log(message)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except Exception as e:
        log(f"# Error: {type(e).__name__}: {e}")
        raise
