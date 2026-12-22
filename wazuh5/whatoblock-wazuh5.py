#!/usr/bin/env python3
# Copyright 2026 whatoblock.com
# SPDX-License-Identifier: Apache-2.0
"""Bring whatoblock IP Intelligence verdicts into Wazuh 5.

install  Loads the whatoblock integration, a decoder and rules by verdict, into the custom space of
         the Wazuh indexer's Content Manager, and creates the detector that runs its rules.
enrich   Looks up the source addresses of recent findings and appends one JSON line per lookup to
         a file that a Wazuh agent reads. The decoder and the rules turn each line into a finding
         by verdict. Run it every minute.
rules    Looks up the source addresses of recent findings and keeps them in Sigma rules, one list
         per verdict, which raise a finding for every later event from a listed address. Run it
         every hour.

A failed lookup never makes an address look clean: enrich writes it as not checked, and rules
keeps the line the address had and tries again on the next run.
"""

import argparse
import ipaddress
import json
import os
import sys
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import requests
import yaml

VERSION = "1.1.0"
API_URL = "https://api.whatoblock.com"
INDEXER_URL = "https://localhost:9200"
CM = "/_plugins/_content_manager"
DETECTORS = "/_plugins/_security_analytics/detectors"
FINDINGS = "wazuh-findings-v5-*"
# Every events data stream but unclassified, as the standard detectors that read all integrations.
EVENT_INDICES = [
    f"wazuh-events-v5-{category}"
    for category in (
        "access-management",
        "applications",
        "cloud-services",
        "network-activity",
        "other",
        "security",
        "system-activity",
    )
]
INTEGRATION = "whatoblock"
DECODER = "decoder/whatoblock/0"
DECODER_FILE = "decoder_whatoblock_0.yml"
LEVELS = ["informational", "low", "medium", "high", "critical"]

# The smallest plan's addresses per request. Larger plans can raise it with --batch-size.
BATCH_SIZE = 50
CACHE_SECONDS = 3600
KNOWN_SERVICE_SECONDS = 86400
PENDING_SECONDS = 86400
MAX_RETRY_AFTER = 60
# The API takes about one request a second per account: batches are sent no closer than this.
REQUEST_INTERVAL = 1.1
ATTEMPTS = 3
# Findings carry the time of their event and are written a minute or two after it, so each run
# reads back this far before the end of the last one.
OVERLAP_SECONDS = 600
# Each rule is compiled into one query string, which the indexer refuses past 32000 characters
# (search.query.max_query_string_length): about 110 characters per IPv6 address.
LIST_SIZE = 250
LIST_RULES = {
    "malicious": ("high", "whatoblock list: malicious source {{source.ip}}"),
    "suspicious": ("medium", "whatoblock list: suspicious source {{source.ip}}"),
    "known_service": ("informational", "whatoblock list: known service {{source.ip}}"),
}


class ApiError(Exception):
    def __init__(self, code, message="", retry_after=None):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.retry_after = retry_after


class IndexerError(Exception):
    pass


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="whatoblock-wazuh5",
        description="whatoblock IP Intelligence verdicts for Wazuh 5.",
        epilog="WAZUH_INDEXER_USERNAME and WAZUH_INDEXER_PASSWORD hold the Wazuh indexer login.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    commands = parser.add_subparsers(dest="command", required=True)

    install = commands.add_parser("install", help="load the integration into the custom space")
    install.add_argument(
        "--content",
        default=str(Path(__file__).resolve().parent / "content"),
        help="directory with integration.yml, decoders/ and rules/ (default: %(default)s)",
    )

    enrich = commands.add_parser("enrich", help="write the verdicts of recent finding addresses")
    enrich.add_argument("--output", default="/var/log/whatoblock/verdicts.ndjson")

    rules = commands.add_parser("rules", help="keep lists of recent finding addresses in rules")
    rules.add_argument("--file", help="also look up the addresses in this file, one per line")

    uninstall = commands.add_parser(
        "uninstall", help="remove the detector and the integration from the custom space"
    )

    for command in (install, enrich, rules, uninstall):
        command.add_argument("--indexer", default=INDEXER_URL, help="Wazuh indexer URL")
        command.add_argument("--ca-file", help="certificate authority of the indexer certificate")
    for command in (enrich, rules):
        command.add_argument("--api-key-file", default="/etc/whatoblock/api-key")
        command.add_argument("--api-url", default=API_URL, help="default: %(default)s")
        command.add_argument(
            "--state", help="state file (default: /var/lib/whatoblock-wazuh5/COMMAND.json)"
        )
        command.add_argument(
            "--field",
            action="append",
            help="address field of the findings, repeat for more than one (default: source.ip)",
        )
        command.add_argument(
            "--min-level",
            choices=LEVELS,
            default="low",
            help="look up the addresses of findings of this level and above (default: %(default)s)",
        )
        command.add_argument(
            "--batch-size",
            type=int,
            default=BATCH_SIZE,
            help="addresses per request, up to your plan's limit (default: %(default)s)",
        )
    args = parser.parse_args(argv)

    indexer = Indexer(
        args.indexer,
        (os.environ.get("WAZUH_INDEXER_USERNAME"), os.environ.get("WAZUH_INDEXER_PASSWORD")),
        args.ca_file or True,
    )
    try:
        if args.command == "install":
            return install_content(indexer, Path(args.content))
        if args.command == "uninstall":
            return uninstall_content(indexer)
        return run(args, indexer)
    except (IndexerError, requests.RequestException) as e:
        print(f"Wazuh indexer: {e}", file=sys.stderr)
        return 1


class Indexer:
    def __init__(self, url, auth, verify):
        self.url = url.rstrip("/")
        self.session = requests.Session()
        self.session.auth = auth
        self.session.verify = verify
        self.session.headers["User-Agent"] = f"whatoblock-wazuh5/{VERSION}"

    def request(self, method, path, body=None):
        response = self.session.request(method, self.url + path, json=body, timeout=120)
        if response.status_code >= 400:
            raise IndexerError(f"{method} {path}: {response.status_code} {response.text[:500]}")
        return response.json()


# Lookups


def run(args, indexer):
    now = time.time()
    state_path = args.state or f"/var/lib/whatoblock-wazuh5/{args.command}.json"
    state = load_state(state_path)
    with open(args.api_key_file) as f:
        api_key = f.read().strip()

    since = state["until"] - OVERLAP_SECONDS if state["until"] else now - OVERLAP_SECONDS
    seen = recent_addresses(indexer, args.field or ["source.ip"], args.min_level, since, now)
    if getattr(args, "file", None):
        with open(args.file) as f:
            seen += [line.strip() for line in f if line.strip() and not line.startswith("#")]
    known, pending = state["addresses"], state["pending"]
    due = [
        address
        for address in dict.fromkeys(list(pending) + seen)
        if is_global(address) and not checked_lately(known.get(address), now)
    ]

    if state["quota_until"] > now:
        answers, unchecked = {}, dict.fromkeys(due, "quota_exhausted")
    else:
        answers, unchecked, quota_until = lookup(
            due, api_key, args.batch_size, now, args.api_url.rstrip("/")
        )
        state["quota_until"] = quota_until
    newly_unchecked = [address for address in unchecked if address not in pending]
    for address, answer in answers.items():
        known[address] = {
            "verdict": answer["verdict"],
            "valid_until": answer["valid_until"],
            "checked": now,
        }
        pending.pop(address, None)
    for address in unchecked:
        pending.setdefault(address, now)
    for address in [a for a, first in pending.items() if now - first > PENDING_SECONDS]:
        del pending[address]
    for address in [a for a, entry in known.items() if keep_until(entry) <= now]:
        del known[address]

    summary = {
        "looked_up": len(due),
        "verdicts": Counter(answer["verdict"] for answer in answers.values()),
        "not_checked": len(unchecked),
        "errors": sorted(set(unchecked.values())),
    }
    status = 2 if unchecked else 0
    if args.command == "enrich":
        write_lines(
            args.output,
            [summarise(answer, now) for answer in answers.values()]
            + [failure(address, unchecked[address]) for address in newly_unchecked],
        )
    else:
        try:
            unpromoted = state.setdefault("unpromoted", {"changed": [], "removed": []})
            summary.update(update_lists(indexer, known, now, unpromoted))
        except (IndexerError, requests.RequestException) as e:
            # The answers are kept: the next run writes the lists again.
            print(f"Wazuh indexer: {e}", file=sys.stderr)
            status = 1
    state["until"] = now
    save_state(state_path, state)
    print(json.dumps(summary))
    return status


def load_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return {"until": None, "addresses": {}, "pending": {}, "quota_until": 0}


def save_state(path, state):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, path)


def recent_addresses(indexer, fields, min_level, since, until):
    """The distinct values of `fields` in the findings stamped between `since` and `until`."""
    addresses = []
    for field in fields:
        after = None
        while True:
            composite = {"size": 1000, "sources": [{"address": {"terms": {"field": field}}}]}
            if after:
                composite["after"] = after
            body = {
                "size": 0,
                "query": {
                    "bool": {
                        "filter": [
                            {"range": {"@timestamp": {"gte": iso(since), "lte": iso(until)}}},
                            {"terms": {"wazuh.rule.level": LEVELS[LEVELS.index(min_level) :]}},
                        ]
                    }
                },
                "aggs": {"addresses": {"composite": composite}},
            }
            found = indexer.request("POST", f"/{FINDINGS}/_search", body)
            buckets = found["aggregations"]["addresses"]["buckets"]
            addresses += [bucket["key"]["address"] for bucket in buckets]
            after = found["aggregations"]["addresses"].get("after_key")
            if not buckets or not after:
                break
    return addresses


def is_global(address):
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def checked_lately(entry, now):
    if entry is None or now - entry["checked"] >= CACHE_SECONDS:
        return False
    return not entry["valid_until"] or parse_time(entry["valid_until"]) > now


def keep_until(entry):
    if entry["verdict"] == "known_service":
        return entry["checked"] + KNOWN_SERVICE_SECONDS
    until = entry["checked"] + CACHE_SECONDS
    if entry["valid_until"]:
        until = max(until, parse_time(entry["valid_until"]))
    return until


def lookup(addresses, api_key, batch_size, now, url=API_URL):
    """Answers by the address as sent, the addresses not checked with the reason, and the time
    until which the allowance is used up (0 when it is not).

    After a request fails, or the allowance runs out, the remaining batches are not sent.
    """
    answers, unchecked, quota_until = {}, {}, 0
    session = requests.Session()
    session.headers.update(
        {
            "X-API-Key": api_key,
            "User-Agent": f"whatoblock-wazuh5/{VERSION}",
            "Accept": "application/json",
        }
    )
    pacer = Pacer()
    for start in range(0, len(addresses), batch_size):
        batch = addresses[start : start + batch_size]
        try:
            body = post_batch(session, url, batch, pacer)
            found = {}
            for entry in body["results"]:
                sent = entry.get("input") or entry["ip"]
                found[sent] = entry if entry.get("verdict") else entry.get("error", "bad_response")
            for entry in body.get("errors") or []:
                found[entry["input"]] = entry["error"]
        except ApiError as e:
            print(f"lookup failed: {e}", file=sys.stderr)
            unchecked.update(dict.fromkeys(addresses[start:], e.code))
            if e.code == "quota_exhausted" and e.retry_after:
                quota_until = now + e.retry_after
            break
        except (KeyError, TypeError, AttributeError):
            print("lookup failed: bad_response: unexpected answer", file=sys.stderr)
            unchecked.update(dict.fromkeys(addresses[start:], "bad_response"))
            break
        for address in batch:
            entry = found.get(address, "bad_response")
            if isinstance(entry, dict):
                answers[address] = entry
            else:
                unchecked[address] = entry
        if "quota_exhausted" in unchecked.values():
            unchecked.update(dict.fromkeys(addresses[start + batch_size :], "quota_exhausted"))
            break
    return answers, unchecked, quota_until


class Pacer:
    """Keeps requests REQUEST_INTERVAL apart."""

    def __init__(self):
        self.last = None

    def wait(self):
        if self.last is not None:
            delay = self.last + REQUEST_INTERVAL - time.monotonic()
            if delay > 0:
                time.sleep(delay)
        self.last = time.monotonic()


def post_batch(session, url, ips, pacer):
    # A retry carries the same key, so a batch answered but lost on the way counts once.
    headers = {"Idempotency-Key": uuid.uuid4().hex}
    for attempt in range(ATTEMPTS):
        last = attempt == ATTEMPTS - 1
        pacer.wait()
        try:
            response = session.post(f"{url}/v1/ip", json={"ips": ips}, headers=headers, timeout=60)
        except requests.Timeout as e:
            if not last:
                continue
            raise ApiError("timeout", str(e)) from e
        except requests.ConnectionError as e:
            if not last:
                continue
            raise ApiError("connection_failed", str(e)) from e
        if response.status_code == 200:
            try:
                body = response.json()
            except ValueError:
                body = None
            if not isinstance(body, dict) or not isinstance(body.get("results"), list):
                raise ApiError("bad_response", "the answer is not the expected JSON")
            return body
        try:
            body = response.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            body = {}
        code = body.get("code") or body.get("error") or f"http_{response.status_code}"
        try:
            wait = int(response.headers["Retry-After"])
        except (KeyError, ValueError):
            wait = None
        retryable = (response.status_code == 429 and code == "rate_limited") or (
            response.status_code in (502, 503, 504)
        )
        if not last and retryable and (wait or 1) <= MAX_RETRY_AFTER:
            time.sleep(wait or 1)
            pacer.last = None  # Retry-After is the wait the API asks for
            continue
        raise ApiError(code, body.get("message", ""), wait)


# enrich


def summarise(answer, now):
    """The line for one answer. Its first key must stay "whatoblock": the decoder checks for it."""
    asn = answer.get("asn") or {}
    usage = answer.get("usage") or {}
    valid_until = answer["valid_until"]
    expired = bool(valid_until) and parse_time(valid_until) <= now
    return {
        "whatoblock": {
            "message": describe(answer["ip"], answer["verdict"], answer["reasons"], valid_until),
            "lookup": "ok",
            "ip": answer["ip"],
            "verdict": answer["verdict"],
            "score": answer["score"],
            "reasons": answer["reasons"],
            "earlier_reasons": answer.get("earlier_reasons") or [],
            "valid_until": valid_until,
            "expired": expired,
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
    }


def describe(ip, verdict, reasons, valid_until):
    if verdict == "not_seen":
        return f"{ip} was not seen"
    text = f"{ip} is {verdict.replace('_', ' ')}"
    if verdict in ("malicious", "suspicious") and valid_until:
        text += f" until {valid_until}"
    return f"{text}: {', '.join(reasons)}" if reasons else text


def failure(address, error):
    return {
        "whatoblock": {
            "message": f"{address} was not checked: {error}",
            "lookup": "failed",
            "ip": address,
            "error": error,
        }
    }


def write_lines(path, events):
    if not events:
        return
    with open(path, "a") as f:
        f.write("".join(json.dumps(event, separators=(",", ":")) + "\n" for event in events))


# rules


def is_listed(entry, now):
    if entry["verdict"] == "known_service":
        return True
    if entry["verdict"] in ("malicious", "suspicious"):
        return bool(entry["valid_until"]) and parse_time(entry["valid_until"]) > now
    return False


def list_rules(known, now):
    """The list rules the addresses call for, by title."""
    wanted = {}
    for verdict, (level, title) in LIST_RULES.items():
        addresses = sorted(
            address
            for address, entry in known.items()
            if entry["verdict"] == verdict and is_listed(entry, now)
        )
        for part, start in enumerate(range(0, len(addresses), LIST_SIZE), 1):
            name = title if part == 1 else f"{title} (part {part})"
            wanted[name] = {
                "metadata": {
                    "title": name,
                    "description": f"Source addresses the whatoblock IP Intelligence API answered "
                    f"{verdict} for, kept up to date by whatoblock-wazuh5 rules.",
                    "author": "whatoblock.com",
                    "references": ["https://whatoblock.com/documentation/ip-lookup-api"],
                },
                "enabled": True,
                "status": "experimental",
                "level": level,
                "logsource": {"product": INTEGRATION, "category": "threat"},
                "detection": {
                    "condition": "selection",
                    "selection": {"source.ip": addresses[start : start + LIST_SIZE]},
                },
            }
    return wanted


def update_lists(indexer, known, now, unpromoted):
    """Write the list rules into the draft space and promote them.

    `unpromoted` holds the rules changed or removed in the draft space and not promoted yet. It is
    kept in the state, so that a run which fails halfway is completed by the next one.
    """
    integration = find_one(
        indexer, "integrations", "draft", {"document.metadata.title": INTEGRATION}
    )
    if not integration:
        raise IndexerError(
            "the whatoblock integration is not in the draft space, run install first"
        )
    wanted = list_rules(known, now)
    current = {
        rule["metadata"]["title"]: rule
        for rule in find_documents(indexer, "rules", "draft", integration["rules"])
        if rule["metadata"]["title"].startswith("whatoblock list: ")
    }
    for title, resource in wanted.items():
        rule = current.get(title)
        if rule is None:
            created = indexer.request(
                "POST", f"{CM}/rules", {"integration": integration["id"], "resource": resource}
            )
            unpromoted["changed"].append(created["message"])
        elif rule["detection"] != resource["detection"]:
            indexer.request("PUT", f"{CM}/rules/{rule['id']}", {"resource": resource})
            unpromoted["changed"].append(rule["id"])
    for title in current.keys() - wanted.keys():
        indexer.request("DELETE", f"{CM}/rules/{current[title]['id']}")
        unpromoted["removed"].append(current[title]["id"])
    changes = len(unpromoted["changed"]) + len(unpromoted["removed"])
    if changes:
        ids = {*unpromoted["changed"], *unpromoted["removed"], integration["id"]}
        promote(indexer, ids, unpromoted["removed"])
        update_detector(indexer)
        unpromoted["changed"], unpromoted["removed"] = [], []
    return {
        "listed": sum(len(rule["detection"]["selection"]["source.ip"]) for rule in wanted.values()),
        "list_rules": len(wanted),
        "rules_changed": changes,
    }


# install


def install_content(indexer, content):
    integration = find_one(
        indexer, "integrations", "draft", {"document.metadata.title": INTEGRATION}
    )
    if integration:
        integration_id = integration["id"]
    else:
        resource = yaml.safe_load((content / "integration.yml").read_text())
        integration_id = indexer.request("POST", f"{CM}/integrations", {"resource": resource})[
            "message"
        ]
    ours = {integration_id}

    resource = yaml.safe_load((content / "decoders" / DECODER_FILE).read_text())
    decoder = find_one(indexer, "decoders", "draft", {"document.name": DECODER})
    decoder_id = put(indexer, "decoders", decoder, integration_id, resource)
    ours.add(decoder_id)

    for path in sorted((content / "rules").glob("*.yml")):
        resource = yaml.safe_load(path.read_text())
        rule = find_one(
            indexer, "rules", "draft", {"document.metadata.title": resource["metadata"]["title"]}
        )
        ours.add(put(indexer, "rules", rule, integration_id, resource))

    policy = find_one(indexer, "policies", "draft", {})
    if policy["root_decoder"] not in (None, "", decoder_id):
        raise IndexerError(
            f"the draft policy has another root decoder ({policy['root_decoder']}): make "
            f"{DECODER} one of its children, or install into a deployment without custom decoders"
        )
    if policy["root_decoder"] != decoder_id:
        set_root_decoder(indexer, policy, decoder_id)
        ours.add(policy["id"])

    promote(indexer, ours)
    detector_id = update_detector(indexer)
    print(
        json.dumps({"integration": integration_id, "decoder": decoder_id, "detector": detector_id})
    )
    return 0


def uninstall_content(indexer):
    """Delete the detector, then the rules, the decoder and the integration, and promote that."""
    found = indexer.request(
        "POST", f"{DETECTORS}/_search", {"size": 100, "query": {"match_all": {}}}
    )
    detectors = [
        hit["_id"] for hit in found["hits"]["hits"] if hit["_source"]["name"] == INTEGRATION
    ]
    for detector_id in detectors:
        indexer.request("DELETE", f"{DETECTORS}/{detector_id}")
    integration = find_one(
        indexer, "integrations", "draft", {"document.metadata.title": INTEGRATION}
    )
    removed = []
    if integration:
        policy = find_one(indexer, "policies", "draft", {})
        if policy["root_decoder"] in integration["decoders"]:
            set_root_decoder(indexer, policy, "")
        for kind in ("rules", "decoders"):
            for resource_id in list(integration[kind]):
                indexer.request("DELETE", f"{CM}/{kind}/{resource_id}")
                removed.append(resource_id)
        indexer.request("DELETE", f"{CM}/integrations/{integration['id']}")
        removed.append(integration["id"])
        promote(indexer, {*removed, policy["id"]}, removed)
    print(json.dumps({"detectors_deleted": detectors, "resources_deleted": len(removed)}))
    return 0


def set_root_decoder(indexer, policy, decoder_id):
    resource = {key: policy[key] for key in ("metadata", "integrations", "filters", "enrichments")}
    resource.update(
        root_decoder=decoder_id,
        enabled=True,
        index_unclassified_events=policy["index_unclassified_events"],
        index_discarded_events=policy["index_discarded_events"],
    )
    resource["metadata"] = {
        key: resource["metadata"].get(key) or ("" if key != "references" else [])
        for key in ("title", "author", "description", "documentation", "references")
    }
    indexer.request("PUT", f"{CM}/policy/draft", {"resource": resource})


def put(indexer, kind, current, integration_id, resource):
    """Create the resource in the draft space, or update it. Its id."""
    if current is None:
        body = {"integration": integration_id, "resource": resource}
        return indexer.request("POST", f"{CM}/{kind}", body)["message"]
    indexer.request("PUT", f"{CM}/{kind}/{current['id']}", {"resource": resource})
    return current["id"]


def find_documents(indexer, kind, space, ids):
    if not ids:
        return []
    query = {"bool": {"filter": [{"term": {"space.name": space}}, {"terms": {"document.id": ids}}]}}
    found = indexer.request(
        "POST", f"/wazuh-threatintel-{kind}/_search", {"size": len(ids), "query": query}
    )
    return [hit["_source"]["document"] for hit in found["hits"]["hits"]]


def find_one(indexer, kind, space, match):
    filters = [{"term": {"space.name": space}}]
    filters += [{"term": {field: value}} for field, value in match.items()]
    found = indexer.request(
        "POST",
        f"/wazuh-threatintel-{kind}/_search",
        {"size": 1, "query": {"bool": {"filter": filters}}},
    )
    hits = found["hits"]["hits"]
    return hits[0]["_source"]["document"] if hits else None


def promote(indexer, ids, removed=()):
    """Promote the changes to `ids`, and only those, from draft to test and from test to custom.

    `removed` are the ids deleted from the draft space just before.
    """
    for space in ("draft", "test"):
        for _ in range(10):
            preview = indexer.request("GET", f"{CM}/promote?space={space}")["changes"]
            # Something deleted a moment ago is missing from the preview until the index refreshes.
            listed = {
                change["id"]
                for entries in preview.values()
                for change in entries
                if change["operation"] == "remove"
            }
            if space == "test" or listed >= set(removed):
                break
            time.sleep(1)
        changes = {
            kind: [change for change in entries if change["id"] in ids]
            for kind, entries in preview.items()
        }
        if any(changes.values()):
            indexer.request("POST", f"{CM}/promote", {"space": space, "changes": changes})


def update_detector(indexer):
    """Point the whatoblock detector at every rule of the integration in the custom space."""
    integration = find_one(
        indexer, "integrations", "custom", {"document.metadata.title": INTEGRATION}
    )
    found = indexer.request(
        "POST", f"{DETECTORS}/_search", {"size": 100, "query": {"match_all": {}}}
    )
    detector = next(
        (hit for hit in found["hits"]["hits"] if hit["_source"]["name"] == INTEGRATION), None
    )
    body = {
        "type": "detector",
        "name": INTEGRATION,
        "detector_type": INTEGRATION,
        "enabled": True,
        "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
        "inputs": [
            {
                "detector_input": {
                    "description": "whatoblock IP Intelligence verdicts",
                    "indices": EVENT_INDICES,
                    "custom_rules": [{"id": rule} for rule in integration["rules"]],
                    "pre_packaged_rules": [],
                }
            }
        ],
        "triggers": [],
    }
    if detector is None:
        return indexer.request("POST", DETECTORS, body)["_id"]
    # Keep what may have been set in the dashboard: the schedule, the state and the triggers.
    for key in ("enabled", "schedule", "triggers"):
        body[key] = detector["_source"][key]
    indexer.request("PUT", f"{DETECTORS}/{detector['_id']}", body)
    return detector["_id"]


def iso(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


if __name__ == "__main__":
    sys.exit(main())
