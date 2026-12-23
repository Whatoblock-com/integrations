"""OpenCTI internal enrichment connector for the whatoblock IP Intelligence API."""

import copy
import ipaddress
from datetime import UTC, datetime

from pycti import Indicator

from whatoblock import converter

TLP_ORDER = ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]


def tlp_rank(value):
    """Rank of a TLP level. Accepts amber or TLP:AMBER, and reads TLP:WHITE as TLP:CLEAR."""
    level = value.strip().upper()
    if not level.startswith("TLP:"):
        level = "TLP:" + level
    if level == "TLP:WHITE":
        level = "TLP:CLEAR"
    if level not in TLP_ORDER:
        raise ValueError(f"Unknown TLP level {value!r}")
    return TLP_ORDER.index(level)


# The API reads at most 45 characters, the longest form of an IPv6 address.
MAX_ADDRESS_LENGTH = 45


def refusal_reason(value):
    """Why the API would refuse the value (400 invalid_ip), or None for a single address.

    Python accepts an IPv6 zone id (fe80::1%eth0), the API does not.
    """
    if not isinstance(value, str):
        return "is not a single IP address"
    if "%" in value:
        return "has an IPv6 zone id, which the API does not accept"
    if len(value) > MAX_ADDRESS_LENGTH or value != value.strip():
        return "is not a single IP address"
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return "is not a single IP address"
    return None


class WhatoblockConnector:
    def __init__(self, helper, client, max_tlp, suspicious_indicators):
        self.helper = helper
        self.client = client
        self.max_tlp_rank = tlp_rank(max_tlp)
        self.suspicious_indicators = suspicious_indicators
        self.scope = {s.strip().lower() for s in helper.connect_scope.split(",")}
        self.now = lambda: datetime.now(UTC).replace(microsecond=0)
        self._bundle_sent = False

    def start(self):
        for verdict, color in converter.VERDICT_COLORS.items():
            label = self.helper.api.label.read_or_create_unchecked(
                value=converter.LABEL_PREFIX + verdict, color=color
            )
            if label is None:
                self.helper.connector_logger.warning(
                    "Label could not be created, create it by hand to set its color",
                    {"label": converter.LABEL_PREFIX + verdict},
                )
        self.helper.listen(message_callback=self.process_message)

    def process_message(self, data):
        self._bundle_sent = False
        try:
            return self._process(data)
        except Exception:
            # A playbook waits for exactly one bundle, also when the lookup failed. A bundle that
            # was already handed over (even if that raised) is not sent again: the next step
            # would run twice.
            if self._from_playbook(data) and not self._bundle_sent:
                self._send(data["stix_objects"])
            raise

    @staticmethod
    def _from_playbook(data):
        return not data.get("event_type")

    def _send(self, objects):
        bundle = self.helper.stix2_create_bundle(objects)
        self._bundle_sent = True
        self.helper.send_stix2_bundle(bundle, cleanup_inconsistent_bundle=True)

    def _skip(self, data, message):
        if self._from_playbook(data):
            self._send(data["stix_objects"])
        self.helper.connector_logger.info(message)
        return message

    def _tlp_allowed(self, entity):
        for marking in entity.get("objectMarking") or []:
            if marking.get("definition_type") != "TLP":
                continue
            try:
                if tlp_rank(marking["definition"]) > self.max_tlp_rank:
                    return False
            except ValueError:
                return False
        return True

    def _process(self, data):
        entity = data["enrichment_entity"]
        stix_entity = data["stix_entity"]
        entity_type = entity["entity_type"]
        value = stix_entity.get("value", "")

        if entity_type.lower() not in self.scope:
            return self._skip(data, f"{entity_type} is not in the connector scope")
        if not self._tlp_allowed(entity):
            return self._skip(
                data, "TLP of the observable is above CONNECTOR_MAX_TLP, nothing sent"
            )
        refusal = refusal_reason(value)
        if refusal:
            return self._skip(data, f"{value!r} {refusal}, nothing sent")

        # Raises on any failure: the work shows the error and the observable keeps its state.
        answer = self.client.lookup(value)
        verdict = answer["verdict"]
        now = self.now()
        labels = converter.labels_for(answer)
        # Outside a draft, a bundle that goes to validation must not be bypassed by API updates.
        direct = self._direct_updates_allowed()

        pattern = converter.pattern_for(entity_type, value)
        wanted = converter.indicator_wanted(answer, now, self.suspicious_indicators)
        # OpenCTI keeps one indicator per pattern and our indicator's id comes from the pattern:
        # an indicator another author created for the address is never changed, neither through
        # the API nor through the bundle.
        indicator = self._existing_indicator(pattern)
        ours = bool(indicator) and self._is_ours(indicator)
        foreign = bool(indicator) and not ours

        # The whole bundle is built before anything changes in OpenCTI: an answer it cannot be
        # built from fails the work, and the observable keeps its labels and our indicator.
        # The bundle is built on a copy: the message stays as received (a playbook gets it back
        # unchanged when sending fails), and the observable in the copy loses the whatoblock
        # labels the answer no longer gives, as it does in OpenCTI below (only then).
        objects, observable = self._without_stale_labels(data, labels, drop=direct)
        if verdict != "not_seen":
            markings = [m["standard_id"] for m in entity.get("objectMarking") or []]
            converter.enrich_observable(observable, answer, labels)
            objects += [converter.AUTHOR]
            objects += converter.context_objects(observable, answer, markings)
            if wanted and not foreign:
                objects += converter.indicator_objects(
                    observable, entity_type, answer, markings, now
                )

        removed = self._remove_outdated_labels(entity, labels) if direct else set()
        revoked = direct and ours and not wanted and self._revoke(indicator, now)
        if direct and ours and wanted:
            self._refresh(indicator, answer)

        result = f"{verdict} (score {answer['score']})"
        if removed:
            result += f", removed {', '.join(sorted(removed))}"
        if revoked:
            result += ", indicator revoked"
        if not direct and verdict == "not_seen":
            result += ", earlier results left as they are while validation is on"
        elif not direct:
            result += ", earlier results left to validation"

        if verdict == "not_seen":
            if self._from_playbook(data):
                self._send(objects)
            return result

        if wanted and foreign:
            result += ", indicator of another author left as it is"
        elif wanted:
            result += f", indicator valid until {answer['valid_until']}"
        self._send(objects)
        return result

    def _direct_updates_allowed(self):
        """No API update outside a draft when the bundle goes to validation.

        pycti sets the draft and force_validation of each message on the helper, and reads
        CONNECTOR_VALIDATE_BEFORE_IMPORT into connect_validate_before_import.
        """
        if getattr(self.helper, "draft_id", None):
            return True
        return not (
            getattr(self.helper, "connect_validate_before_import", False)
            or getattr(self.helper, "force_validation", False)
        )

    @staticmethod
    def _without_stale_labels(data, labels, drop=True):
        """A copy of the received objects, with the observable's stale whatoblock labels removed.

        With drop=False (no label came off through the API) the labels stay. Returns the copy and
        the observable in it.
        """
        stix_entity = data["stix_entity"]
        objects = []
        observable = None
        for obj in data["stix_objects"]:
            if obj.get("id") == stix_entity["id"] and observable is None:
                observable = (
                    converter.without_stale_labels(obj, labels) if drop else copy.deepcopy(obj)
                )
                objects.append(observable)
            else:
                objects.append(copy.deepcopy(obj))
        if observable is None:
            observable = (
                converter.without_stale_labels(stix_entity, labels)
                if drop
                else copy.deepcopy(stix_entity)
            )
            objects.append(observable)
        return objects, observable

    def _remove_outdated_labels(self, entity, labels):
        """A bundle only adds labels, so our labels the answer no longer gives come off by API."""
        removed = set()
        for label in entity.get("objectLabel") or []:
            value = label.get("value", "")
            if value.startswith(converter.LABEL_PREFIX) and value not in labels:
                self.helper.api.stix_cyber_observable.remove_label(
                    id=entity["id"], label_id=label["id"]
                )
                removed.add(value)
        return removed

    def _existing_indicator(self, pattern):
        """The indicator OpenCTI holds for this pattern, whoever created it."""
        return self.helper.api.indicator.read(id=Indicator.generate_id(pattern))

    @staticmethod
    def _is_ours(indicator):
        """Whether this connector's author created the indicator."""
        return (indicator.get("createdBy") or {}).get("standard_id") == converter.AUTHOR.id

    def _revoke(self, indicator, now):
        if indicator.get("revoked"):
            return False
        self.helper.api.stix_domain_object.update_field(
            id=indicator["id"],
            input=[
                {"key": "revoked", "value": [True]},
                {
                    "key": "valid_until",
                    "value": [now.isoformat().replace("+00:00", "Z")],
                },
                {"key": "x_opencti_detection", "value": [False]},
            ],
        )
        return True

    def _refresh(self, indicator, answer):
        """A bundle neither reactivates a revoked indicator nor moves its valid_until."""
        indicator_type, confidence = converter.INDICATOR_TYPES[answer["verdict"]]
        self.helper.api.stix_domain_object.update_field(
            id=indicator["id"],
            input=[
                {"key": "revoked", "value": [False]},
                {"key": "valid_until", "value": [answer["valid_until"]]},
                {"key": "x_opencti_score", "value": [int(answer["score"])]},
                {
                    "key": "x_opencti_detection",
                    "value": [answer["verdict"] == "malicious"],
                },
                {"key": "indicator_types", "value": [indicator_type]},
                {"key": "confidence", "value": [confidence]},
            ],
        )
        # The bundle adds the label of the new verdict, the one of the earlier verdict comes off.
        keep = converter.LABEL_PREFIX + answer["verdict"]
        for label in indicator.get("objectLabel") or []:
            value = label.get("value", "")
            if value.startswith(converter.LABEL_PREFIX) and value != keep:
                self.helper.api.stix_domain_object.remove_label(
                    id=indicator["id"], label_id=label["id"]
                )
