"""Look up the addresses of recent events and keep one ECS threat indicator per address.

Each indicator document has the address as its _id, so a later lookup replaces the verdict, and an
address whose verdict dropped or expired loses its indicator. Addresses the API could not check
keep whatever they had before.
"""

import argparse
import ipaddress
import logging
import os
import sys
from collections import Counter
from datetime import datetime, timezone

from elasticsearch import Elasticsearch

from . import __version__
from .api import BATCH_SIZE, Client

log = logging.getLogger("whatoblock_elastic")

INDEX = "whatoblock-indicators"
FEED = {
    "name": "whatoblock IP Intelligence",
    "reference": "https://whatoblock.com/documentation/ip-lookup-api",
}
CONFIDENCE = {"malicious": "High", "suspicious": "Medium"}
# Left out of the aggregation so they do not take the places of public addresses. The API would
# answer them not_seen.
NON_GLOBAL = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
]

KEYWORD = {"type": "keyword"}
DATE = {"type": "date"}
MAPPINGS = {
    "dynamic": False,
    "properties": {
        "@timestamp": DATE,
        "event": {"properties": {"kind": KEYWORD, "category": KEYWORD, "type": KEYWORD}},
        "threat": {
            "properties": {
                "feed": {"properties": {"name": KEYWORD, "reference": KEYWORD}},
                "indicator": {
                    "properties": {
                        "type": KEYWORD,
                        "ip": {"type": "ip"},
                        "name": KEYWORD,
                        "provider": KEYWORD,
                        "confidence": KEYWORD,
                        "description": KEYWORD,
                        "first_seen": DATE,
                        "last_seen": DATE,
                        "modified_at": DATE,
                        "sightings": {"type": "long"},
                        "reference": KEYWORD,
                        "geo": {"properties": {"country_iso_code": KEYWORD}},
                        "as": {
                            "properties": {
                                "number": {"type": "long"},
                                "organization": {"properties": {"name": KEYWORD}},
                            }
                        },
                    }
                },
            }
        },
        "whatoblock": {
            "properties": {
                "verdict": KEYWORD,
                "score": {"type": "integer"},
                "reasons": KEYWORD,
                "earlier_reasons": KEYWORD,
                "valid_until": DATE,
                "shared_exit": {"type": "boolean"},
                "tags": KEYWORD,
            }
        },
    },
}


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def is_global(address):
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def addresses_from_events(es, pattern, fields, since, limit):
    """The public addresses in `fields` of the events since `since`, most frequent first."""
    aggs = {
        f"f{i}": {
            "filter": {"bool": {"must_not": [{"term": {name: net}} for net in NON_GLOBAL]}},
            "aggs": {"addresses": {"terms": {"field": name, "size": limit}}},
        }
        for i, name in enumerate(fields)
    }
    response = es.search(
        index=pattern, size=0, query={"range": {"@timestamp": {"gte": since}}}, aggs=aggs
    )
    counts = Counter()
    for agg in response["aggregations"].values():
        for bucket in agg["addresses"]["buckets"]:
            counts[bucket["key"]] += bucket["doc_count"]
    return [address for address, _ in counts.most_common() if is_global(address)][:limit]


def addresses_from_file(path, limit):
    with open(path) as f:
        lines = (line.strip() for line in f)
        addresses = [line for line in lines if line and not line.startswith("#")]
    return addresses[:limit]


def is_current(answer, verdicts, now):
    """An indicator only for the chosen verdicts, and only while valid_until lies ahead."""
    valid_until = answer.get("valid_until")
    return answer["verdict"] in verdicts and bool(valid_until) and parse_time(valid_until) > now


def sightings(observations):
    scanner = observations.get("scanner") or {}
    counts = [scanner.get("tcp"), scanner.get("udp")]
    counts += [observations.get(key) for key in ("heartbeat", "c2_client", "c2_server")]
    return sum(n or 0 for n in counts)


def describe(answer):
    text = (
        f"whatoblock {answer['verdict']}, score {answer['score']}, valid until "
        f"{answer['valid_until']}: {', '.join(answer['reasons'])}"
    )
    if answer.get("earlier_reasons"):
        text += f" (earlier: {', '.join(answer['earlier_reasons'])})"
    return text


def to_document(answer, now):
    ip = answer["ip"]
    indicator = {
        "type": "ipv6-addr" if ":" in ip else "ipv4-addr",
        "ip": ip,
        "name": ip,
        "provider": "whatoblock",
        "confidence": CONFIDENCE[answer["verdict"]],
        # Alerts copy only threat.indicator.* into threat.enrichments, so the verdict and the
        # reasons have to be readable from here.
        "description": describe(answer),
        "first_seen": answer.get("first_seen"),
        "last_seen": answer.get("last_seen"),
        "modified_at": (answer.get("as_of") or {}).get("lookup_snapshot"),
        "sightings": sightings(answer.get("observations") or {}),
        "reference": answer.get("evidence_url"),
    }
    if answer.get("country"):
        indicator["geo"] = {"country_iso_code": answer["country"]}
    if answer.get("asn"):
        indicator["as"] = {"number": answer["asn"]["number"]}
        if answer["asn"].get("name"):
            indicator["as"]["organization"] = {"name": answer["asn"]["name"]}
    return {
        "@timestamp": now.isoformat(),
        "event": {"kind": "enrichment", "category": ["threat"], "type": ["indicator"]},
        "threat": {
            "feed": FEED,
            "indicator": {key: value for key, value in indicator.items() if value is not None},
        },
        "whatoblock": {
            "verdict": answer["verdict"],
            "score": answer["score"],
            "reasons": answer["reasons"],
            "earlier_reasons": answer.get("earlier_reasons") or [],
            "valid_until": answer["valid_until"],
            "shared_exit": answer.get("shared_exit"),
            "tags": [tag["name"] for tag in answer.get("tags") or []],
        },
    }


def ensure_index(es, index):
    if not es.indices.exists(index=index):
        es.indices.create(index=index, mappings=MAPPINGS)


def sync(es, client, addresses, index=INDEX, include_suspicious=False, now=None):
    """Look up `addresses` and bring their indicators in `index` up to date.

    Returns counts by verdict and by what was done, and the addresses that were not checked.
    """
    now = now or datetime.now(timezone.utc)
    verdicts = {"malicious", "suspicious"} if include_suspicious else {"malicious"}
    result = client.lookup(addresses)
    counts = Counter()
    operations = []
    for answer in result.answers.values():
        counts[answer["verdict"]] += 1
        if is_current(answer, verdicts, now):
            operations.append({"index": {"_index": index, "_id": answer["ip"]}})
            operations.append(to_document(answer, now))
        else:
            operations.append({"delete": {"_index": index, "_id": answer["ip"]}})
    if operations:
        for item in es.bulk(operations=operations)["items"]:
            ((action, outcome),) = item.items()
            if action == "index" and outcome["status"] < 300:
                counts["written"] += 1
            elif action == "delete" and outcome["status"] < 300:
                counts["removed"] += 1
            elif not (action == "delete" and outcome["status"] == 404):
                counts["failed"] += 1
                log.error("could not %s %s: %s", action, outcome["_id"], outcome.get("error"))
    expired = es.delete_by_query(
        index=index,
        query={"range": {"whatoblock.valid_until": {"lte": now.isoformat()}}},
        conflicts="proceed",
    )
    counts["expired"] += expired["deleted"]
    return counts, result.unchecked


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="whatoblock-elastic-sync",
        description="Look up addresses in the whatoblock IP Intelligence API and keep one ECS "
        "threat indicator per malicious address in Elasticsearch.",
        epilog="Environment: ELASTICSEARCH_URL, ELASTICSEARCH_API_KEY, WHATOBLOCK_API_KEY, "
        "and ELASTICSEARCH_CA_CERTS for a cluster with its own certificate authority.",
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--events",
        default="logs-*",
        metavar="PATTERN",
        help="index pattern of the events to take addresses from (default: %(default)s)",
    )
    source.add_argument("--file", help="take addresses from a file, one per line, instead")
    parser.add_argument(
        "--field",
        action="append",
        help="address field of the events, repeat for more than one (default: source.ip)",
    )
    parser.add_argument(
        "--since", default="now-1h", help="events since this time (default: %(default)s)"
    )
    parser.add_argument(
        "--max-addresses",
        type=int,
        default=1000,
        metavar="N",
        help="look up at most N addresses, the most frequent first (default: %(default)s)",
    )
    parser.add_argument(
        "--include-suspicious",
        action="store_true",
        help="also keep suspicious answers as indicators while their valid_until lies ahead",
    )
    parser.add_argument("--index", default=INDEX, help="indicator index (default: %(default)s)")
    parser.add_argument(
        "--batch-size",
        type=int,
        default=BATCH_SIZE,
        metavar="N",
        help="addresses per request, up to your plan's limit (default: %(default)s)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    missing = [
        name
        for name in ("ELASTICSEARCH_URL", "ELASTICSEARCH_API_KEY", "WHATOBLOCK_API_KEY")
        if not os.environ.get(name)
    ]
    if missing:
        parser.error(f"set {', '.join(missing)}")

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    logging.getLogger("elastic_transport").setLevel(logging.WARNING)

    es = Elasticsearch(
        os.environ["ELASTICSEARCH_URL"],
        api_key=os.environ["ELASTICSEARCH_API_KEY"],
        ca_certs=os.environ.get("ELASTICSEARCH_CA_CERTS"),
    )
    client = Client(os.environ["WHATOBLOCK_API_KEY"], batch_size=args.batch_size)

    if args.file:
        addresses = addresses_from_file(args.file, args.max_addresses)
    else:
        fields = args.field or ["source.ip"]
        addresses = addresses_from_events(es, args.events, fields, args.since, args.max_addresses)

    ensure_index(es, args.index)
    counts, unchecked = sync(es, client, addresses, args.index, args.include_suspicious)
    log.info(
        "looked up %d addresses: %d malicious, %d suspicious, %d known_service, %d not_seen; "
        "indicators written %d, removed %d, expired %d",
        len(addresses),
        counts["malicious"],
        counts["suspicious"],
        counts["known_service"],
        counts["not_seen"],
        counts["written"],
        counts["removed"],
        counts["expired"],
    )
    if unchecked:
        reasons = Counter(unchecked.values())
        log.warning(
            "not checked, indicators left as they were: %d (%s)",
            len(unchecked),
            ", ".join(f"{code} {n}" for code, n in reasons.most_common()),
        )
    if counts["failed"]:
        return 1
    return 2 if unchecked else 0


if __name__ == "__main__":
    sys.exit(main())
