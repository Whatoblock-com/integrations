"""whatoblock IP Intelligence expansion module for MISP.

Looks up ip-src and ip-dst attributes, also with a port, and tags them with the verdict of the whatoblock
IP Intelligence API. The module answers in the simplified result format: the row for the enriched attribute
carries the current tags and lists every other tag this module manages under remove_tags, so enriching an
attribute again replaces its earlier verdict instead of adding to it.
"""

import ipaddress
import json
import time
import uuid

import requests

mispattributes = {
    "topics": ["Blocklists and reputation", "Threat intelligence lookups"],
    "input": ["ip-src", "ip-dst", "ip-src|port", "ip-dst|port"],
    "output": ["link", "text"],
    "objects": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.1",
    "author": "whatoblock",
    "description": "Tag IP addresses with the verdict and reasons of the whatoblock IP Intelligence API.",
    "module-type": ["expansion"],
    "name": "whatoblock IP Intelligence",
    "logo": "",
    "requirements": ["A whatoblock API key"],
    "features": (
        "Looks up the address of an ip-src, ip-dst, ip-src|port or ip-dst|port attribute and tags it with one"
        " whatoblock:verdict tag (malicious, suspicious, known_service or not_seen) and whatoblock:reason tags."
        ' With taxonomy_tags set to true it also adds ioc:artifact-state="malicious", false-positive:risk="high"'
        " and RSIT and Tor tags for what the address did. Enriching again removes the tags the new answer no"
        " longer gives (MISP 2.5.53 or later, with the tagger permission). A text attribute holds the verdict,"
        " the reasons and valid_until, and a link attribute points to the evidence. to_ids is never changed: MISP"
        " ignores it in enrichment results. A failed lookup returns an error and leaves the attribute as it was."
        " Enable the whatoblock taxonomy so that users with only the tagger permission can use its tags."
    ),
    "references": ["https://whatoblock.com/documentation/ip-lookup-api"],
    "input": "An ip-src, ip-dst, ip-src|port or ip-dst|port attribute.",
    "output": "Tags on the enriched attribute, a text attribute with the verdict and a link to the evidence.",
    "data-source": "external",
}
moduleconfig = {
    # With redacted, MISP shows the saved key as ***** and its settings API does not return it.
    "api_key": {
        "description": "Your whatoblock API key, from your profile on whatoblock.com. Required.",
        "redacted": True,
    },
    "taxonomy_tags": (
        "true or false (default: false). When true, the module also adds ioc, rsit, tor and false-positive tags,"
        " and enriching again removes those tags when the new answer does not give them, even if an analyst"
        " added them."
    ),
}

API_URL = "https://api.whatoblock.com/v1/ip/"
USER_AGENT = "whatoblock-misp/" + moduleinfo["version"]
# MISP 3.0 sends its own timeout with each query; older versions wait 10 seconds by default.
DEFAULT_TIMEOUT = 10
# The module stops this many seconds before that timeout, so MISP shows its error instead of a bare timeout.
TIMEOUT_MARGIN = 1
MIN_TIMEOUT = 1
MAX_RETRY_AFTER = 60
RETRY_CODES = ("rate_limited", "unavailable")

VERDICTS = ("malicious", "suspicious", "known_service", "not_seen")
# Every reason code the API documents. Codes added later are left out of the tags, as the API asks.
REASONS = (
    "malicious_earlier",
    "shared_egress",
    "c2_server",
    "c2_download",
    "malicious_behaviour",
    "scanning_broad",
    "ddos_l7",
    "exploit_attempt",
    "scanning",
    "oast_callback",
    "residential_proxy",
    "open_proxy",
    "datacenter_proxy",
    "tor_exit",
    "scanning_udp",
    "spoofable_only",
    "known_scanner",
    "ai_crawler",
    "web_crawler",
    "shared_front_end",
    "allowlisted",
    "not_globally_routable",
)
# A known service also lists what we saw it do, so only the reasons that make it one are tagged.
KNOWN_SERVICE_REASONS = {"known_scanner", "ai_crawler", "web_crawler", "shared_front_end", "allowlisted"}

MALICIOUS_TAG = 'ioc:artifact-state="malicious"'
KNOWN_SERVICE_TAG = 'false-positive:risk="high"'
BRUTE_FORCE_TAG = 'rsit:intrusion-attempts="brute-force"'
BRUTE_FORCE_BEHAVIOUR = {"login_bruteforce", "login_slow_bruteforce", "user_enumeration"}
REASON_TAXONOMY = {
    "c2_server": 'rsit:malicious-code="c2-server"',
    "c2_download": 'rsit:malicious-code="infected-system"',
    "malicious_behaviour": 'rsit:intrusion-attempts="exploit"',
    "exploit_attempt": 'rsit:intrusion-attempts="exploit"',
    "ddos_l7": 'rsit:availability="ddos"',
    "scanning_broad": 'rsit:information-gathering="scanner"',
    "scanning": 'rsit:information-gathering="scanner"',
    "tor_exit": 'tor:tor-relay-type="exit-relay"',
}


def verdict_tag(verdict):
    return f'whatoblock:verdict="{verdict}"'


def reason_tag(reason):
    return f'whatoblock:reason="{reason}"'


WHATOBLOCK_TAGS = {*(verdict_tag(v) for v in VERDICTS), *(reason_tag(r) for r in REASONS)}
TAXONOMY_TAGS = {MALICIOUS_TAG, KNOWN_SERVICE_TAG, BRUTE_FORCE_TAG, *REASON_TAXONOMY.values()}
TRUE_VALUES = ("1", "true", "yes", "on")
FALSE_VALUES = ("", "0", "false", "no", "off")


class NotChecked(Exception):
    """The lookup failed, so the address was not checked."""


def lookup(ip, api_key, budget):
    """Return the API answer for one address.

    A dropped connection, a rate limit or a busy moment is tried once more when the wait fits in the budget.
    Both tries carry the same Idempotency-Key, so the API counts the lookup once.
    """
    deadline = time.monotonic() + budget
    headers = {
        "X-API-Key": api_key,
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
        "Idempotency-Key": uuid.uuid4().hex,
    }
    retried = False
    while True:
        timeout = max(deadline - time.monotonic(), MIN_TIMEOUT)
        try:
            response = requests.get(API_URL + ip, headers=headers, timeout=timeout)
        except requests.Timeout:
            raise NotChecked("whatoblock API did not answer in time") from None
        except requests.RequestException as exc:
            if retried or deadline - time.monotonic() < MIN_TIMEOUT:
                raise NotChecked(f"whatoblock API not reachable ({type(exc).__name__})") from None
            retried = True
            continue
        try:
            body = response.json()
        except ValueError:
            body = None
        if response.status_code == 200:
            if not isinstance(body, dict) or body.get("verdict") not in VERDICTS:
                raise NotChecked("whatoblock API sent an answer without a verdict")
            return body
        status = response.status_code
        body = body if isinstance(body, dict) else {}
        code = body.get("code") or default_code(status)
        wait = retry_after(response)
        fits = wait <= MAX_RETRY_AFTER and wait < deadline - time.monotonic() - MIN_TIMEOUT
        if not retried and code in RETRY_CODES and fits:
            retried = True
            time.sleep(wait)
            continue
        error = f"whatoblock API {status} {code}".rstrip()
        message = str(body.get("message") or "")[:200]
        raise NotChecked(error + (f": {message}" if message else ""))


def default_code(status):
    """The code for a refusal without a JSON body, such as one from a proxy or CDN on the way."""
    if status == 429:
        return "rate_limited"
    if status >= 500:
        return "unavailable"
    return ""


def retry_after(response):
    try:
        return max(int(response.headers.get("Retry-After", "1")), 0)
    except ValueError:
        return MAX_RETRY_AFTER + 1


def tags_for(answer, taxonomy_tags):
    """The tags for an answer. Every answer gets exactly one whatoblock:verdict tag, not_seen included."""
    verdict = answer["verdict"]
    reasons = [r for r in answer.get("reasons") or [] if r in REASONS]
    if verdict == "known_service":
        reasons = [r for r in reasons if r in KNOWN_SERVICE_REASONS]
    # A not_seen answer has no reason, or not_globally_routable for a private or reserved address.
    tags = [verdict_tag(verdict), *(reason_tag(r) for r in reasons)]
    if not taxonomy_tags:
        return tags
    if verdict == "known_service":
        tags.append(KNOWN_SERVICE_TAG)
    if verdict == "malicious":
        tags.append(MALICIOUS_TAG)
    if verdict in ("malicious", "suspicious"):
        tags.extend(REASON_TAXONOMY[r] for r in reasons if r in REASON_TAXONOMY)
        behaviour = {t.get("name") for t in answer.get("tags") or [] if isinstance(t, dict)}
        if behaviour & BRUTE_FORCE_BEHAVIOUR:
            tags.append(BRUTE_FORCE_TAG)
    return list(dict.fromkeys(tags))


def summary(answer):
    text = f"{answer['ip']} {answer['verdict']}"
    if answer.get("valid_until"):
        text += f" until {answer['valid_until']}"
    if answer.get("reasons"):
        text += ": " + ", ".join(answer["reasons"])
    if answer.get("earlier_reasons"):
        text += "; earlier " + ", ".join(answer["earlier_reasons"])
    return text


def build_results(attribute_type, value, answer, taxonomy_tags=False):
    tags = tags_for(answer, taxonomy_tags)
    # Tags of other taxonomies are only taken off when this module is set to add them.
    managed = WHATOBLOCK_TAGS | TAXONOMY_TAGS if taxonomy_tags else WHATOBLOCK_TAGS
    rows = []
    if answer["verdict"] != "not_seen":
        rows.append({"types": ["text"], "values": [summary(answer)], "comment": "whatoblock IP Intelligence"})
        if answer.get("evidence_url"):
            comment = f"whatoblock evidence for {answer['ip']}"
            rows.append({"types": ["link"], "values": [answer["evidence_url"]], "comment": comment})
    # remove_tags is never empty: that is what makes MISP change the tags of the attribute the event already
    # holds instead of trying to create it a second time.
    remove_tags = sorted(managed.difference(tags))
    rows.append({"types": [attribute_type], "values": [value], "tags": tags, "remove_tags": remove_tags})
    return {"results": rows}


def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)
    config = request.get("config") or {}
    api_key = str(config.get("api_key") or "").strip()
    if not api_key:
        return {"error": "The whatoblock API key is missing (Plugin.Enrichment_whatoblock_api_key)."}
    taxonomy_tags = str(config.get("taxonomy_tags") or "").strip().lower()
    if taxonomy_tags not in TRUE_VALUES + FALSE_VALUES:
        return {"error": "Plugin.Enrichment_whatoblock_taxonomy_tags must be true or false."}
    attribute_type = next((t for t in mispattributes["input"] if request.get(t)), None)
    if attribute_type is None:
        return {"error": "Send an ip-src, ip-dst, ip-src|port or ip-dst|port attribute."}
    value = request[attribute_type]
    ip = str(value).split("|", 1)[0].strip()
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        address = None
    # Python accepts a zone id (fe80::1%eth0), the API does not.
    if address is None or "%" in ip:
        return {"error": f"Not an IP address: {ip[:64]}"}
    try:
        timeout = float(request.get("timeout") or DEFAULT_TIMEOUT)
    except (TypeError, ValueError):
        timeout = DEFAULT_TIMEOUT
    try:
        answer = lookup(str(address), api_key, max(timeout - TIMEOUT_MARGIN, MIN_TIMEOUT))
    except NotChecked as exc:
        # An error keeps the attribute as it was. An empty result would read as a clean address.
        return {"error": str(exc)}
    return build_results(attribute_type, value, answer, taxonomy_tags in TRUE_VALUES)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
