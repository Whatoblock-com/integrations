"""Turn an IP Intelligence answer into STIX objects for OpenCTI."""

import copy
from datetime import datetime

import stix2
from pycti import (
    STIX_EXT_OCTI_SCO,
    Identity,
    Indicator,
    Location,
    OpenCTIStix2,
    StixCoreRelationship,
)

LABEL_PREFIX = "whatoblock:"
VERDICT_COLORS = {
    "malicious": "#d32f2f",
    "suspicious": "#f57c00",
    "known_service": "#4caf50",
}
KNOWN_SERVICE_REASONS = {
    "known_scanner",
    "ai_crawler",
    "web_crawler",
    "shared_front_end",
    "allowlisted",
}
# One fixed confidence per verdict: the score ranks addresses within a verdict, it is no confidence.
INDICATOR_TYPES = {
    "malicious": ("malicious-activity", 85),
    "suspicious": ("anomalous-activity", 45),
}

AUTHOR = stix2.Identity(
    id=Identity.generate_id("whatoblock", "organization"),
    name="whatoblock",
    identity_class="organization",
    description="whatoblock IP Intelligence, verdicts from honeypot sensor evidence.",
)


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def labels_for(answer):
    """The whatoblock labels an answer gives an observable: the verdict and its reasons."""
    verdict = answer["verdict"]
    if verdict == "not_seen":
        return set()
    reasons = answer.get("reasons") or []
    if verdict == "known_service":
        # A known service also lists what we saw it do: keep only what makes it known.
        reasons = [r for r in reasons if r in KNOWN_SERVICE_REASONS]
    return {LABEL_PREFIX + verdict} | {LABEL_PREFIX + r for r in reasons}


def indicator_wanted(answer, now, suspicious_indicators):
    verdict = answer["verdict"]
    if verdict == "malicious" or (verdict == "suspicious" and suspicious_indicators):
        valid_until = parse_time(answer.get("valid_until"))
        return valid_until is not None and valid_until > now
    return False


def pattern_for(entity_type, ip):
    stix_type = "ipv6-addr" if entity_type == "IPv6-Addr" else "ipv4-addr"
    return f"[{stix_type}:value = '{ip}']"


def summary(answer):
    lines = [f"whatoblock verdict **{answer['verdict']}**, score {answer['score']}."]
    if answer.get("reasons"):
        lines.append("Reasons: " + ", ".join(answer["reasons"]) + ".")
    if answer.get("earlier_reasons"):
        lines.append("Earlier reasons: " + ", ".join(answer["earlier_reasons"]) + ".")
    if answer.get("last_seen"):
        window = answer.get("window") or {}
        lines.append(
            f"Seen from {answer['first_seen']} to {answer['last_seen']} "
            f"in the last {window.get('hours')} hours, valid until {answer.get('valid_until')}."
        )
    return "\n\n".join(lines)


def evidence_reference(answer):
    if not answer.get("evidence_url"):
        return None
    return {
        "source_name": "whatoblock",
        "url": answer["evidence_url"],
        "description": "Evidence behind the verdict on IP Intelligence",
    }


def _relationship(relationship_type, source_id, target_id, markings):
    return stix2.Relationship(
        id=StixCoreRelationship.generate_id(relationship_type, source_id, target_id),
        relationship_type=relationship_type,
        source_ref=source_id,
        target_ref=target_id,
        created_by_ref=AUTHOR.id,
        object_marking_refs=markings or None,
    )


def without_stale_labels(stix_object, keep):
    """A copy of a STIX object without the whatoblock labels that are not in `keep`.

    OpenCTI puts the labels of an observable in `labels`, `x_opencti_labels`, `x_opencti_tags` or
    the `labels` of an extension: all are filtered. Other labels and properties stay, and
    `stix_object` is not changed.
    """

    def stale(value):
        return isinstance(value, str) and value.startswith(LABEL_PREFIX) and value not in keep

    result = copy.deepcopy(stix_object)
    extensions = result.get("extensions")
    holders = [result]
    if isinstance(extensions, dict):
        holders += [e for e in extensions.values() if isinstance(e, dict)]
    for holder in holders:
        for key in ("labels", "x_opencti_labels"):
            if isinstance(holder.get(key), list):
                holder[key] = [v for v in holder[key] if not stale(v)]
        if isinstance(holder.get("x_opencti_tags"), list):
            holder["x_opencti_tags"] = [
                t
                for t in holder["x_opencti_tags"]
                if not (isinstance(t, dict) and stale(t.get("value")))
            ]
    return result


def enrich_observable(stix_entity, answer, labels):
    """Set score, labels and the evidence link on the observable itself (in place)."""
    score = 0 if answer["verdict"] == "known_service" else int(answer["score"])
    OpenCTIStix2.put_attribute_in_extension(stix_entity, STIX_EXT_OCTI_SCO, "score", score)
    for label in sorted(labels):
        OpenCTIStix2.put_attribute_in_extension(
            stix_entity, STIX_EXT_OCTI_SCO, "labels", label, True
        )
    reference = evidence_reference(answer)
    if reference:
        OpenCTIStix2.put_attribute_in_extension(
            stix_entity, STIX_EXT_OCTI_SCO, "external_references", reference, True
        )


def context_objects(stix_entity, answer, markings):
    """AS, country and C2 sample hashes, each linked to the observable."""
    objects = []
    asn = answer.get("asn") or {}
    if asn.get("number"):
        autonomous_system = stix2.AutonomousSystem(
            number=int(asn["number"]),
            name=asn.get("name") or f"AS{asn['number']}",
            custom_properties={"x_opencti_created_by_ref": AUTHOR.id},
        )
        objects += [
            autonomous_system,
            _relationship("belongs-to", stix_entity["id"], autonomous_system.id, markings),
        ]
    country_code = answer.get("country")
    if country_code:
        country = stix2.Location(
            id=Location.generate_id(country_code, "Country"),
            name=country_code,
            country=country_code,
            custom_properties={
                "x_opencti_location_type": "Country",
                "x_opencti_aliases": [country_code],
            },
        )
        objects += [
            country,
            _relationship("located-at", stix_entity["id"], country.id, markings),
        ]
    # The API lists a sample once for each C2 that served it.
    seen = set()
    for sample in (answer.get("c2") or {}).get("samples") or []:
        if not sample.get("sha256") or sample["sha256"] in seen:
            continue
        seen.add(sample["sha256"])
        hashes = {
            name: sample[key]
            for key, name in (("sha256", "SHA-256"), ("sha1", "SHA-1"), ("md5", "MD5"))
            if sample.get(key)
        }
        sample_file = stix2.File(
            hashes=hashes,
            custom_properties={"x_opencti_created_by_ref": AUTHOR.id},
        )
        objects += [
            sample_file,
            _relationship("related-to", stix_entity["id"], sample_file.id, markings),
        ]
    return objects


def indicator_objects(stix_entity, entity_type, answer, markings, now):
    verdict = answer["verdict"]
    indicator_type, confidence = INDICATOR_TYPES[verdict]
    ip = stix_entity["value"]
    pattern = pattern_for(entity_type, ip)
    reference = evidence_reference(answer)
    indicator = stix2.Indicator(
        id=Indicator.generate_id(pattern),
        name=ip,
        description=summary(answer),
        pattern=pattern,
        pattern_type="stix",
        valid_from=parse_time(answer.get("last_seen")) or now,
        valid_until=parse_time(answer["valid_until"]),
        indicator_types=[indicator_type],
        confidence=confidence,
        labels=[LABEL_PREFIX + verdict],
        created_by_ref=AUTHOR.id,
        object_marking_refs=markings or None,
        external_references=[reference] if reference else None,
        custom_properties={
            "x_opencti_score": int(answer["score"]),
            "x_opencti_main_observable_type": entity_type,
            "x_opencti_detection": verdict == "malicious",
        },
    )
    return [
        indicator,
        _relationship("based-on", indicator.id, stix_entity["id"], markings),
    ]
