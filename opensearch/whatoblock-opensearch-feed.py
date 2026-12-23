#!/usr/bin/env python3
# Copyright 2026 whatoblock.com
# SPDX-License-Identifier: Apache-2.0
"""Keep an OpenSearch Security Analytics threat intelligence source in step with a whatoblock feed.

Downloads a saved blocklist feed in the plain format, one address per line, and uploads its
addresses as the IOCs of a threat intelligence source of the type IOC_UPLOAD. Each upload replaces
the IOCs of the source, so an address that left the feed stops matching. Run it from cron every
hour. A feed that did not change since the last run is not uploaded again.
"""

import argparse
import ipaddress
import json
import os
import sys
import time

import requests

VERSION = "1.0.1"
API_URL = "https://api.whatoblock.com"
SOURCES_PATH = "/_plugins/_security_analytics/threat_intel/sources"
MAX_RETRY_AFTER = 60


class FeedError(Exception):
    def __init__(self, status, code, message=""):
        super().__init__(f"{status} {code}: {message}" if message else f"{status} {code}")
        self.code = code


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="whatoblock-opensearch-feed",
        description="Upload a whatoblock blocklist feed as an OpenSearch Security Analytics "
        "threat intelligence source.",
        epilog="OPENSEARCH_USERNAME and OPENSEARCH_PASSWORD hold the OpenSearch login.",
    )
    parser.add_argument("feed", help="the feed code, bl- and 12 characters")
    parser.add_argument("--api-key-file", default="/etc/whatoblock/api-key")
    parser.add_argument("--opensearch", default="https://localhost:9200", help="OpenSearch URL")
    parser.add_argument("--ca-file", help="certificate authority of the OpenSearch certificate")
    parser.add_argument("--source-name", help="name of the source (default: whatoblock FEED)")
    parser.add_argument("--state-dir", default="/var/lib/whatoblock-opensearch")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args(argv)

    with open(args.api_key_file) as f:
        api_key = f.read().strip()
    name = args.source_name or f"whatoblock {args.feed}"
    state_path = os.path.join(args.state_dir, f"{args.feed}.json")
    state = load_state(state_path)

    opensearch = requests.Session()
    opensearch.auth = (os.environ.get("OPENSEARCH_USERNAME"), os.environ.get("OPENSEARCH_PASSWORD"))
    opensearch.verify = args.ca_file or True
    base = args.opensearch.rstrip("/")

    try:
        source_id = find_source(opensearch, base, name, state.get("source_id"))
        # The ETag only says what the source holds when it is the source of the last upload.
        etag = state.get("etag") if source_id and source_id == state.get("source_id") else None
        feed = fetch_feed(args.feed, api_key, etag)
    except FeedError as e:
        print(f"feed not downloaded, the source keeps its IOCs: {e}", file=sys.stderr)
        return 2
    except requests.RequestException as e:
        print(f"failed: {e}", file=sys.stderr)
        return 1

    summary = {"source": name, "feed_status": feed["status"]}
    if feed["body"] is None:
        summary["changed"] = False
    else:
        try:
            addresses, networks = parse_feed(feed["body"], feed["entries"])
        except FeedError as e:
            print(f"feed not read, the source keeps its IOCs: {e}", file=sys.stderr)
            return 2
        try:
            if addresses:
                source_id = upload(opensearch, base, source_id, name, args.feed, addresses)
            elif source_id:
                # OpenSearch refuses a source without IOCs: an empty feed removes the source.
                delete_source(opensearch, base, source_id)
                source_id = None
        except requests.RequestException as e:
            print(f"upload to OpenSearch failed: {e}", file=sys.stderr)
            return 1
        state = {"source_id": source_id, "etag": feed["etag"]}
        save_state(state_path, state)
        summary.update(changed=True, iocs=len(addresses), networks_left_out=networks)
        if networks:
            print(
                f"{networks} network entries left out: OpenSearch matches single addresses only, "
                "turn off /24 aggregation for this feed",
                file=sys.stderr,
            )
    summary["source_id"] = source_id
    print(json.dumps(summary))
    return 0


def load_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save_state(path, state):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, path)


def fetch_feed(code, api_key, etag):
    """The feed body, or None when it did not change since `etag`."""
    headers = {"X-API-Key": api_key, "User-Agent": f"whatoblock-opensearch/{VERSION}"}
    if etag:
        headers["If-None-Match"] = etag
    url = f"{API_URL}/v1/blocklists/{code}/feed"
    for attempt in (1, 2):
        # A redirect is never followed: it would send the key to another host.
        response = requests.get(url, headers=headers, timeout=120, allow_redirects=False)
        if response.status_code in (429, 503) and attempt == 1:
            retry_after = response.headers.get("Retry-After", "")
            ascii_digits = retry_after.isascii() and retry_after.isdigit()
            if ascii_digits and int(retry_after) <= MAX_RETRY_AFTER:
                time.sleep(int(retry_after))
                continue
        break
    status = response.headers.get("X-Feed-Status", "ready")
    if response.status_code == 304:
        return {"body": None, "etag": etag, "status": status}
    if response.status_code != 200:
        try:
            error = response.json()
        except (ValueError, RecursionError):
            error = None
        if not isinstance(error, dict):
            error = {}
        code = error.get("code")
        message = error.get("message")
        if response.is_redirect:
            code, message = "redirect_not_followed", response.headers.get("Location", "")
        raise FeedError(
            response.status_code,
            code if isinstance(code, str) else "error",
            message if isinstance(message, str) else "",
        )
    content_type = response.headers.get("Content-Type", "").split(";")[0].strip().lower()
    if content_type != "text/plain":
        raise FeedError(200, "not_a_plain_feed", f"Content-Type {content_type or 'missing'}")
    return {
        "body": response.text,
        "etag": response.headers.get("ETag"),
        "status": status,
        "entries": response.headers.get("X-Feed-Entries"),
    }


def parse_feed(body, entries=None):
    """The single addresses of a plain feed, and how many network entries it held.

    A line that is no address or network means the body is not a plain feed, and a body without
    entries is only taken as an empty feed when the API says it has none. Either raises FeedError,
    so that such a body never replaces or removes the source.
    """
    addresses = []
    networks = 0
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            network = ipaddress.ip_network(line, strict=False)
        except ValueError:
            raise FeedError(200, "not_a_plain_feed", "a line is not an address") from None
        if network.num_addresses == 1:
            addresses.append(str(network.network_address))
        else:
            networks += 1
    if not addresses and not networks and entries != "0":
        raise FeedError(200, "not_a_plain_feed", "no entries and no X-Feed-Entries: 0")
    return list(dict.fromkeys(addresses)), networks


def iocs(addresses, code):
    return [
        {
            "name": address,
            "type": "ipv6-addr" if ":" in address else "ipv4-addr",
            "value": address,
            "severity": "high",
            "labels": ["whatoblock"],
            "description": f"whatoblock blocklist feed {code}",
            "spec_version": "2.1",
        }
        for address in addresses
    ]


def find_source(session, base, name, source_id):
    """The id of the source: the one this tool created, or the one with this name."""
    if source_id:
        response = session.get(f"{base}{SOURCES_PATH}/{source_id}", timeout=60)
        if response.status_code == 200:
            return source_id
        if response.status_code != 404:
            response.raise_for_status()
    query = {"query": {"term": {"source_config.name.keyword": name}}}
    response = session.post(f"{base}{SOURCES_PATH}/_search", json=query, timeout=60)
    response.raise_for_status()
    hits = response.json().get("hits", {}).get("hits", [])
    return hits[0]["_id"] if hits else None


def upload(session, base, source_id, name, code, addresses):
    body = {
        "name": name,
        "description": f"whatoblock blocklist feed {code}",
        "format": "STIX2",
        "type": "IOC_UPLOAD",
        "source": {"ioc_upload": {"file_name": f"{code}.json", "iocs": iocs(addresses, code)}},
        "enabled": False,
        "enabled_for_scan": True,
        "ioc_types": ["ipv4-addr", "ipv6-addr"],
    }
    if source_id:
        response = session.put(f"{base}{SOURCES_PATH}/{source_id}", json=body, timeout=300)
    else:
        response = session.post(f"{base}{SOURCES_PATH}", json=body, timeout=300)
    if not response.ok:
        raise requests.HTTPError(f"{response.status_code} {response.text[:500]}", response=response)
    return response.json()["_id"]


def delete_source(session, base, source_id):
    response = session.delete(f"{base}{SOURCES_PATH}/{source_id}", timeout=60)
    if response.status_code != 404:
        response.raise_for_status()


if __name__ == "__main__":
    sys.exit(main())
