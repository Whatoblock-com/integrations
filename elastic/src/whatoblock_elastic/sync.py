"""Look up the addresses of recent events and keep one ECS threat indicator per address.

Each indicator document has the address as its _id, so a later lookup replaces the verdict, and an
address whose verdict dropped or expired loses its indicator. Addresses the API could not check
keep whatever they had before. When the API refuses or fails partway, the rest is kept in a state
file and asked for first on the next run, so a plan smaller than the traffic still reaches them all.
"""

import argparse
import hashlib
import json
import logging
import os
import sys
from collections import Counter
from datetime import datetime, timezone

import elasticsearch
from elasticsearch import Elasticsearch

from . import __version__
from .addresses import canonical, is_local, is_public, split
from .api import BATCH_SIZE, MAX_BATCH_SIZE, VERDICTS, Client, checked, is_time, parse_time

log = logging.getLogger("whatoblock_elastic")

INDEX = "whatoblock-indicators"
FEED = {
    "name": "whatoblock IP Intelligence",
    "reference": "https://whatoblock.com/documentation/ip-lookup-api",
}
STATE_DIR = "/var/lib/whatoblock-elastic"
# Reasons that lie in the address or in its answer. Asking for these first again could hold up the
# rest, so they wait until they come up in the events or the file again.
NOT_KEPT = {"invalid_ip", "bad_response", "client_error"}
CONFIDENCE = {"malicious": "High", "suspicious": "Medium"}
# Left out of the aggregation so they do not take the places of public addresses. Each holds only
# addresses that are not globally routable (see addresses.py), which are never looked up. The
# addresses that get past this filter are checked one by one before any lookup.
NON_GLOBAL = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    "2001:db8::/32",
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


def is_global(address):
    """Whether address is one address that the API looks up (globally routable)."""
    return is_public(address)


def addresses_from_events(es, pattern, fields, since, limit):
    """The globally routable addresses in `fields` of the events since `since`, most frequent first.

    Addresses are counted in the form the API looks them up, so an IPv4 address inside an IPv6
    address counts for that IPv4 address.
    """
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
    counts, local = Counter(), set()
    for agg in response["aggregations"].values():
        for bucket in agg["addresses"]["buckets"]:
            address = canonical(bucket["key"])
            if address is None:
                continue
            if is_local(address):
                local.add(address)
            else:
                counts[address] += bucket["doc_count"]
    if local:
        log.info("skipped %d addresses that are not globally routable", len(local))
    return [address for address, _ in counts.most_common(limit)]


def addresses_from_file(path, limit):
    """The addresses of a file, one per line, without the ones that are not globally routable.

    Lines that are not one address are kept, so the run reports them as not checked.
    """
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = [line.strip() for line in f]
    values = [line for line in lines if line and not line.startswith("#")]
    public, invalid, local = split(values)
    if local:
        log.info("skipped %d addresses that are not globally routable", local)
    keep = set(public) | set(invalid)
    addresses, seen = [], set()
    for value in values:
        address = canonical(value) or value
        if address in keep and address not in seen:
            seen.add(address)
            addresses.append(address)
    return addresses[:limit]


def pending_file(state_dir, *job):
    """The state file of one job. Jobs that differ in index or source keep their own."""
    name = hashlib.sha256(json.dumps(job).encode()).hexdigest()[:16]
    return os.path.join(state_dir, f"pending-{name}.json")


def load_pending(path):
    """The addresses an earlier run left unchecked, none when the file is missing or unreadable."""
    try:
        with open(path, encoding="utf-8") as f:
            pending = json.load(f)
    except FileNotFoundError:
        return []
    except (OSError, ValueError, RecursionError) as e:
        log.warning("could not read %s: %s", path, type(e).__name__)
        return []
    if not isinstance(pending, list):
        return []
    return [address for address in pending if isinstance(address, str)]


def save_pending(path, unchecked):
    """Keep the addresses the API did not get to, in the order they were asked for."""
    pending = [address for address, reason in unchecked.items() if reason not in NOT_KEPT]
    tmp = f"{path}.tmp"
    try:
        os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(pending, f)
        os.replace(tmp, path)
    except OSError as e:
        log.warning(
            "could not write %s: %s. The next run does not know which addresses are left",
            path,
            e.strerror or type(e).__name__,
        )


def is_current(answer, verdicts, now):
    """An indicator only for the chosen verdicts, and only while valid_until lies ahead."""
    valid_until = answer.get("valid_until")
    return answer["verdict"] in verdicts and is_time(valid_until) and parse_time(valid_until) > now


def _count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def sightings(observations):
    if not isinstance(observations, dict):
        return 0
    scanner = observations.get("scanner")
    scanner = scanner if isinstance(scanner, dict) else {}
    counts = [scanner.get("tcp"), scanner.get("udp")]
    counts += [observations.get(key) for key in ("heartbeat", "c2_client", "c2_server")]
    return sum(_count(n) for n in counts)


def _text(value):
    return value if isinstance(value, str) and value else None


def _time(value):
    return value if is_time(value) else None


def describe(answer):
    text = (
        f"whatoblock {answer['verdict']}, score {answer['score']}, valid until "
        f"{answer['valid_until']}: {', '.join(answer['reasons'])}"
    )
    if answer.get("earlier_reasons"):
        text += f" (earlier: {', '.join(answer['earlier_reasons'])})"
    return text


def to_document(answer, now):
    """The indicator document of a checked answer (api.checked), without odd optional fields."""
    ip = canonical(answer["ip"])
    as_of = answer.get("as_of")
    reference = _text(answer.get("evidence_url"))
    indicator = {
        "type": "ipv6-addr" if ":" in ip else "ipv4-addr",
        "ip": ip,
        "name": ip,
        "provider": "whatoblock",
        "confidence": CONFIDENCE[answer["verdict"]],
        # Alerts copy only threat.indicator.* into threat.enrichments, so the verdict and the
        # reasons have to be readable from here.
        "description": describe(answer),
        "first_seen": _time(answer.get("first_seen")),
        "last_seen": _time(answer.get("last_seen")),
        "modified_at": _time(as_of.get("lookup_snapshot")) if isinstance(as_of, dict) else None,
        "sightings": sightings(answer.get("observations")),
        "reference": reference if reference and reference.startswith("https://") else None,
    }
    if _text(answer.get("country")):
        indicator["geo"] = {"country_iso_code": answer["country"]}
    asn = answer.get("asn")
    if isinstance(asn, dict) and _count(asn.get("number")):
        indicator["as"] = {"number": asn["number"]}
        if _text(asn.get("name")):
            indicator["as"]["organization"] = {"name": asn["name"]}
    tags = answer.get("tags")
    tags = tags if isinstance(tags, list) else []
    shared_exit = answer.get("shared_exit")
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
            "shared_exit": shared_exit if isinstance(shared_exit, bool) else None,
            "tags": [t["name"] for t in tags if isinstance(t, dict) and _text(t.get("name"))],
        },
    }


def ensure_index(es, index):
    if not es.indices.exists(index=index):
        es.indices.create(index=index, mappings=MAPPINGS)


def _parts(client, addresses):
    """The client's answers batch by batch, or all at once for a client without batches()."""
    if hasattr(client, "batches"):
        yield from client.batches(addresses)
    else:
        yield client.lookup(addresses)


def _write(es, operations, counts):
    for item in es.bulk(operations=operations)["items"]:
        ((action, outcome),) = item.items()
        if action == "index" and outcome["status"] < 300:
            counts["written"] += 1
        elif action == "delete" and outcome["status"] < 300:
            counts["removed"] += 1
        elif not (action == "delete" and outcome["status"] == 404):
            counts["failed"] += 1
            log.error("could not %s %s: %s", action, outcome["_id"], outcome.get("error"))


def sync(es, client, addresses, index=INDEX, include_suspicious=False, now=None):
    """Look up `addresses` and bring their indicators in `index` up to date.

    Only globally routable addresses are looked up, the others are counted as "local". Values
    that are not one address are not checked (invalid_ip). The answers of each batch are written
    as soon as the batch is answered, so a later failure keeps what was already answered.

    Returns counts by verdict and by what was done, and the addresses that were not checked.
    """
    now = now or datetime.now(timezone.utc)
    verdicts = {"malicious", "suspicious"} if include_suspicious else {"malicious"}
    public, invalid, local = split(addresses)
    counts = Counter(local=local)
    unchecked = dict.fromkeys(invalid, "invalid_ip")
    done = set()
    for part in _parts(client, public):
        unchecked.update(part.unchecked)
        operations = []
        for sent, answer in part.answers.items():
            if not checked(answer):
                unchecked[sent] = "bad_response"
                continue
            ip = canonical(answer["ip"])
            if ip in done:
                continue
            done.add(ip)
            counts[answer["verdict"]] += 1
            if is_current(answer, verdicts, now):
                operations.append({"index": {"_index": index, "_id": ip}})
                operations.append(to_document(answer, now))
            else:
                operations.append({"delete": {"_index": index, "_id": ip}})
        if operations:
            _write(es, operations, counts)
    expired = es.delete_by_query(
        index=index,
        query={"range": {"whatoblock.valid_until": {"lte": now.isoformat()}}},
        conflicts="proceed",
    )
    counts["expired"] += expired["deleted"]
    return counts, unchecked


def _whole_number(low, high=None):
    def parse(text):
        try:
            value = int(text)
        except ValueError:
            value = None
        if value is None or value < low or (high is not None and value > high):
            span = f"from {low} to {high}" if high is not None else f"of at least {low}"
            raise argparse.ArgumentTypeError(f"must be a whole number {span}")
        return value

    return parse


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
        type=_whole_number(1),
        default=1000,
        metavar="N",
        help="look up at most N addresses, the ones left from the last run first, then the most "
        "frequent (default: %(default)s)",
    )
    parser.add_argument(
        "--include-suspicious",
        action="store_true",
        help="also keep suspicious answers as indicators while their valid_until lies ahead",
    )
    parser.add_argument("--index", default=INDEX, help="indicator index (default: %(default)s)")
    parser.add_argument(
        "--batch-size",
        type=_whole_number(1, MAX_BATCH_SIZE),
        default=BATCH_SIZE,
        metavar="N",
        help=f"addresses per request, up to your plan's limit and at most {MAX_BATCH_SIZE} "
        "(default: %(default)s)",
    )
    parser.add_argument(
        "--state-dir",
        default=STATE_DIR,
        metavar="DIR",
        help="where the addresses not checked are kept for the next run (default: %(default)s)",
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
    # The client logs each retry with a traceback. The error that ends the run is logged below.
    logging.getLogger("elastic_transport").setLevel(logging.ERROR)

    es = Elasticsearch(
        os.environ["ELASTICSEARCH_URL"],
        api_key=os.environ["ELASTICSEARCH_API_KEY"],
        ca_certs=os.environ.get("ELASTICSEARCH_CA_CERTS"),
    )
    client = Client(os.environ["WHATOBLOCK_API_KEY"], batch_size=args.batch_size)

    fields = args.field or ["source.ip"]
    source = ["file", os.path.abspath(args.file)] if args.file else ["events", args.events, *fields]
    state = pending_file(args.state_dir, args.index, *source)

    if args.file:
        try:
            addresses = addresses_from_file(args.file, args.max_addresses)
        except OSError as e:
            log.error("could not read %s: %s", args.file, e.strerror or type(e).__name__)
            return 1
    try:
        if not args.file:
            addresses = addresses_from_events(
                es, args.events, fields, args.since, args.max_addresses
            )
        pending = load_pending(state)
        if pending:
            log.info("%d addresses left from the last run go first", len(pending))
        addresses = list(dict.fromkeys(pending + addresses))[: args.max_addresses]
        ensure_index(es, args.index)
        counts, unchecked = sync(es, client, addresses, args.index, args.include_suspicious)
    except (elasticsearch.ApiError, elasticsearch.TransportError) as e:
        # Indicators written before this stay. The next run looks the addresses up again.
        log.error("Elasticsearch failed: %s", e)
        return 1
    save_pending(state, unchecked)
    log.info(
        "answered %d addresses: %d malicious, %d suspicious, %d known_service, %d not_seen, "
        "indicators written %d, removed %d, expired %d",
        sum(counts[verdict] for verdict in VERDICTS),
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
