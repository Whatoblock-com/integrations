#!/var/ossec/framework/python/bin/python3
# Copyright 2026 whatoblock.com
# SPDX-License-Identifier: Apache-2.0
"""Build the Wazuh CDB list etc/lists/whatoblock from whatoblock IP Intelligence verdicts.

Reads the alerts written since the last run, looks up their source addresses in batches and writes
one line per address: address:malicious, address:suspicious or address:known_service. Run it from
cron on the manager, as root, every hour.

Answers are kept in a state file: an address is looked up again only when it shows up in a new
alert more than an hour after its last lookup. Malicious and suspicious lines stay while their
valid_until lies ahead, known_service lines for a day. Addresses the API could not check are tried
again on the next run and keep the line they had.
"""

import argparse
import ipaddress
import json
import os
import sys
import time
import uuid
from collections import Counter
from datetime import datetime

import requests
import urllib3

VERSION = "1.0.0"
API_URL = "https://api.whatoblock.com"
WAZUH_API_URL = "https://localhost:55000"
# The smallest plan's addresses per request. Larger plans can raise it with --batch-size.
BATCH_SIZE = 50
CACHE_SECONDS = 3600
KNOWN_SERVICE_SECONDS = 86400
MAX_RETRY_AFTER = 60


class ApiError(Exception):
    def __init__(self, code, message=""):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="whatoblock-cdb",
        description="Build the Wazuh CDB list of whatoblock verdicts for the source addresses "
        "of recent alerts.",
        epilog="--reload needs WAZUH_API_USER and WAZUH_API_PASSWORD, a Wazuh server API user "
        "allowed manager:restart. WAZUH_API_URL defaults to " + WAZUH_API_URL + ".",
    )
    parser.add_argument("--alerts", default="/var/ossec/logs/alerts/alerts.json")
    parser.add_argument(
        "--field",
        action="append",
        help="address field of the alerts, repeat for more than one (default: data.srcip)",
    )
    parser.add_argument("--file", help="also look up the addresses in this file, one per line")
    parser.add_argument("--list", default="/var/ossec/etc/lists/whatoblock")
    parser.add_argument("--state", default="/var/ossec/var/whatoblock-cdb.json")
    parser.add_argument("--api-key-file", default="/var/ossec/etc/whatoblock.key")
    parser.add_argument(
        "--batch-size",
        type=int,
        default=BATCH_SIZE,
        help="addresses per request, up to your plan's limit (default: %(default)s)",
    )
    parser.add_argument(
        "--reload",
        action="store_true",
        help="reload the ruleset through the Wazuh server API when the list changed",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args(argv)
    if args.reload and not (
        os.environ.get("WAZUH_API_USER") and os.environ.get("WAZUH_API_PASSWORD")
    ):
        parser.error("--reload needs WAZUH_API_USER and WAZUH_API_PASSWORD")

    now = time.time()
    with open(args.api_key_file) as f:
        api_key = f.read().strip()
    state = load_state(args.state)

    addresses, state["alerts"] = addresses_from_alerts(
        args.alerts, state["alerts"], args.field or ["data.srcip"]
    )
    if args.file:
        with open(args.file) as f:
            addresses += [line.strip() for line in f if line.strip() and not line.startswith("#")]
    known = state["addresses"]
    due = [
        address
        for address in dict.fromkeys(state["pending"] + addresses)
        if is_global(address) and not checked_lately(known.get(address), now)
    ]

    answers, unchecked = lookup(due, api_key, args.batch_size)
    for address, answer in answers.items():
        known[address] = {
            "verdict": answer["verdict"],
            "valid_until": answer["valid_until"],
            "checked": now,
        }
    state["pending"] = list(unchecked)
    for address in [a for a, entry in known.items() if keep_until(entry) <= now]:
        del known[address]

    changed = write_list(args.list, render_list(known, now))
    status = 2 if unchecked else 0
    # A list that changed is loaded by the next reload, also when this one fails.
    if args.reload and (changed or state.get("reload_pending")):
        try:
            reload_ruleset(
                os.environ.get("WAZUH_API_URL", WAZUH_API_URL),
                os.environ["WAZUH_API_USER"],
                os.environ["WAZUH_API_PASSWORD"],
            )
            state["reload_pending"] = False
        except (requests.RequestException, RuntimeError) as e:
            print(f"ruleset reload failed: {e}", file=sys.stderr)
            state["reload_pending"] = True
            status = 1
    save_state(args.state, state)

    print(
        json.dumps(
            {
                "looked_up": len(due),
                "verdicts": Counter(answer["verdict"] for answer in answers.values()),
                "not_checked": len(unchecked),
                "errors": sorted(set(unchecked.values())),
                "listed": sum(1 for entry in known.values() if is_listed(entry, now)),
                "list_changed": changed,
            }
        )
    )
    return status


def load_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return {"alerts": {}, "addresses": {}, "pending": []}


def save_state(path, state):
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, path)


def addresses_from_alerts(path, position, fields):
    """The addresses in `fields` of the alerts written after `position`, and the new position.

    Starts from the beginning of the file when it was rotated since the last run.
    """
    stat = os.stat(path)
    offset = position.get("offset", 0)
    if position.get("inode") != stat.st_ino or stat.st_size < offset:
        offset = 0
    addresses = []
    with open(path, "rb") as f:
        f.seek(offset)
        for line in f:
            if not line.endswith(b"\n"):
                break  # still being written, read it next time
            offset += len(line)
            try:
                alert = json.loads(line)
            except ValueError:
                continue
            for field in fields:
                value = alert
                for part in field.split("."):
                    value = value.get(part) if isinstance(value, dict) else None
                if isinstance(value, str):
                    addresses.append(value)
    return addresses, {"inode": stat.st_ino, "offset": offset}


def is_global(address):
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def checked_lately(entry, now):
    return entry is not None and now - entry["checked"] < CACHE_SECONDS


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def is_listed(entry, now):
    if entry["verdict"] == "known_service":
        return True
    if entry["verdict"] in ("malicious", "suspicious"):
        return bool(entry["valid_until"]) and parse_time(entry["valid_until"]) > now
    return False


def keep_until(entry):
    if entry["verdict"] == "known_service":
        return entry["checked"] + KNOWN_SERVICE_SECONDS
    until = entry["checked"] + CACHE_SECONDS
    if entry["valid_until"]:
        until = max(until, parse_time(entry["valid_until"]))
    return until


def render_list(known, now):
    lines = []
    for address, entry in sorted(known.items()):
        if is_listed(entry, now):
            key = f'"{address}"' if ":" in address else address  # IPv6 keys must be quoted
            lines.append(f"{key}:{entry['verdict']}\n")
    return "".join(lines)


def write_list(path, content):
    """Replace the list when its content changed, keeping its owner and mode. True if it changed."""
    try:
        with open(path) as f:
            if f.read() == content:
                return False
        stat = os.stat(path)
        mode = stat.st_mode & 0o7777
    except FileNotFoundError:
        # A new list gets the owner of etc/lists, wazuh:wazuh, as the lists Wazuh ships.
        stat = os.stat(os.path.dirname(os.path.abspath(path)))
        mode = 0o660
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.chmod(tmp, mode)
    if os.geteuid() == 0:
        os.chown(tmp, stat.st_uid, stat.st_gid)
    os.replace(tmp, path)
    return True


def lookup(addresses, api_key, batch_size):
    """Answers by the address as sent, and the addresses not checked with the reason.

    After a request fails, the remaining batches are not sent.
    """
    answers, unchecked = {}, {}
    session = requests.Session()
    session.headers.update(
        {
            "X-API-Key": api_key,
            "User-Agent": f"whatoblock-wazuh/{VERSION}",
            "Accept": "application/json",
        }
    )
    for start in range(0, len(addresses), batch_size):
        try:
            body = post_batch(session, addresses[start : start + batch_size])
        except ApiError as e:
            print(f"lookup failed: {e}", file=sys.stderr)
            unchecked.update(dict.fromkeys(addresses[start:], e.code))
            break
        for entry in body["results"]:
            sent = entry.get("input", entry["ip"])
            if entry.get("verdict"):
                answers[sent] = entry
            else:
                unchecked[sent] = entry.get("error", "unknown")
        for entry in body["errors"]:
            unchecked[entry["input"]] = entry["error"]
    return answers, unchecked


def post_batch(session, ips):
    # The retry carries the same key, so a batch answered but lost on the way counts once.
    headers = {"Idempotency-Key": uuid.uuid4().hex}
    for attempt in range(2):
        try:
            response = session.post(
                f"{API_URL}/v1/ip", json={"ips": ips}, headers=headers, timeout=60
            )
        except (requests.ConnectionError, requests.Timeout) as e:
            if attempt == 0:
                continue
            raise ApiError("connection_failed", str(e)) from e
        if response.status_code == 200:
            return response.json()
        try:
            body = response.json()
        except ValueError:
            body = {}
        code = body.get("code") or body.get("error") or f"http_{response.status_code}"
        try:
            wait = int(response.headers["Retry-After"])
        except (KeyError, ValueError):
            wait = None
        retryable = (response.status_code == 429 and code == "rate_limited") or (
            response.status_code == 503
        )
        if attempt == 0 and retryable and wait is not None and wait <= MAX_RETRY_AFTER:
            time.sleep(wait)
            continue
        raise ApiError(code, body.get("message", ""))


def reload_ruleset(url, user, password):
    """Ask analysisd to load the changed list (Wazuh 4.13 and later)."""
    session = requests.Session()
    # The server API uses the self signed certificate made at install time unless WAZUH_API_CA
    # names the authority of the one you put in its place.
    session.verify = os.environ.get("WAZUH_API_CA") or False
    if not session.verify:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    response = session.post(
        f"{url}/security/user/authenticate",
        params={"raw": "true"},
        auth=(user, password),
        timeout=30,
    )
    response.raise_for_status()
    response = session.put(
        f"{url}/manager/analysisd/reload",
        headers={"Authorization": f"Bearer {response.text}"},
        timeout=60,
    )
    response.raise_for_status()
    failed = response.json()["data"]["failed_items"]
    if failed:
        raise RuntimeError(f"ruleset reload failed: {failed}")


if __name__ == "__main__":
    sys.exit(main())
