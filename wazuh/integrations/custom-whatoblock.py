# Copyright 2026 whatoblock.com
# SPDX-License-Identifier: Apache-2.0
"""Wazuh integration: look up the source address of an alert in the whatoblock IP Intelligence API.

integratord runs it as: custom-whatoblock <alert file> <api key> <hook url> [debug] [<options file>]
<timeout> <retries>. The result goes back to analysisd as a new event,
{"integration": "whatoblock", "whatoblock": {...}}, and whatoblock_rules.xml turns it into an alert.
A failed lookup is sent as lookup "failed" without a verdict, so an outage never makes an address
look clean.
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

VERSION = "1.0.0"
WAZUH_PATH = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
LOG_FILE = f"{WAZUH_PATH}/logs/integrations.log"
SOCKET_ADDR = f"{WAZUH_PATH}/queue/sockets/queue"
# Integrations run as the wazuh user, which can write to tmp/ but not to var/.
CACHE_FILE = f"{WAZUH_PATH}/tmp/whatoblock-cache.db"

API_URL = "https://api.whatoblock.com"
FIELDS = ["data.srcip"]
CACHE_SECONDS = 3600
MAX_RETRY_AFTER = 60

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

    event = enrich(
        alert,
        api_key=read_api_key(args[APIKEY_INDEX]),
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
    if not ipaddress.ip_address(address).is_global:
        debug(f"# {address} is not a public address")
        return None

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
        # Lookups are used up until the reset: say so without asking the API for every alert.
        if cache.get("quota_exhausted", now) is not None:
            return {"lookup": "failed", "ip": address, "error": "quota_exhausted"}
    try:
        answer = lookup(address, api_key, url, timeout)
    except LookupFailed as e:
        log(f"# Error: lookup of {address} failed: {e.code}")
        if cache and e.code == "quota_exhausted" and e.retry_after:
            cache.put("quota_exhausted", {}, now + e.retry_after)
        return {"lookup": "failed", "ip": address, "error": e.code}
    result = summarise(answer)
    if cache:
        expires = now + CACHE_SECONDS
        if answer["valid_until"] and parse_time(answer["valid_until"]) > now:
            expires = min(expires, parse_time(answer["valid_until"]))
        cache.put(address, result, expires)
    return dict(result, cached=False)


def lookup(address, api_key, url, timeout):
    headers = {
        "X-API-Key": api_key,
        "User-Agent": f"whatoblock-wazuh/{VERSION}",
        "Accept": "application/json",
    }
    for attempt in range(2):
        try:
            response = requests.get(f"{url}/v1/ip/{address}", headers=headers, timeout=timeout)
        except (requests.ConnectionError, requests.Timeout) as e:
            if attempt == 0:
                continue
            raise LookupFailed("connection_failed") from e
        if response.status_code == 200:
            return response.json()
        code = error_code(response)
        wait = retry_after(response)
        retryable = (response.status_code == 429 and code == "rate_limited") or (
            response.status_code == 503
        )
        if attempt == 0 and retryable and wait is not None and wait <= MAX_RETRY_AFTER:
            time.sleep(wait)
            continue
        raise LookupFailed(code, wait)


def error_code(response):
    try:
        body = response.json()
    except ValueError:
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
        "score": answer["score"],
        "reasons": answer["reasons"],
        "earlier_reasons": answer.get("earlier_reasons") or [],
        "valid_until": answer["valid_until"],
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
