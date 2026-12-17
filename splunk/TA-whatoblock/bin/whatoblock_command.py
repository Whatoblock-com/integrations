#!/usr/bin/env python3
"""Streaming search command: ... | whatoblock field=src_ip

Adds the whatoblock IP Intelligence verdict of the address in a field to each event. The distinct
addresses of each chunk are looked up in batches, and each address once per search.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

from splunklib.binding import HTTPError  # noqa: E402
from splunklib.searchcommands import (  # noqa: E402
    Configuration,
    Option,
    StreamingCommand,
    dispatch,
    validators,
)

import whatoblock_api  # noqa: E402

APP = "TA-whatoblock"
VERSION = "1.0.0"
CREDENTIAL = "storage/passwords/whatoblock:api_key:"


class MissingKey(Exception):
    pass


# Runs on the search head only, so the key and the outbound connection are needed there alone.
@Configuration(distributed=False)
class WhatoblockCommand(StreamingCommand):
    field = Option(require=True, validate=validators.Fieldname(), doc="Field holding the address")
    batch_size = Option(
        require=False,
        default=whatoblock_api.DEFAULT_BATCH_SIZE,
        validate=validators.Integer(1, 1000),
        doc="Addresses per request, up to your plan's maximum",
    )

    def __init__(self):
        super().__init__()
        self._client = None
        self._found = {}
        self._failure = None

    def stream(self, records):
        records = list(records)
        addresses = dict.fromkeys(a for a in map(self._address, records) if a)
        new = [a for a in addresses if a not in self._found]
        if new:
            self._lookup(new)
        empty = dict.fromkeys(whatoblock_api.FIELDS)
        for record in records:
            record.update(empty)
            address = self._address(record)
            if address:
                record.update(self._found[address])
            yield record

    def _address(self, record):
        value = record.get(self.field)
        if isinstance(value, str):
            return value.strip() or None
        return None

    def _lookup(self, addresses):
        valid = []
        for address in addresses:
            if whatoblock_api.is_address(address):
                valid.append(address)
            else:
                self._found[address] = {"wtb_status": "invalid_ip"}
        if valid and not self._failure:
            self._query(valid)
        for address in valid:
            # Without an answer an address gets no verdict, never a clean one.
            self._found.setdefault(address, {"wtb_status": self._failure or "not_answered"})

    def _query(self, addresses):
        try:
            client = self._get_client()
        except MissingKey as err:
            self._fail("failed no_api_key", str(err))
            return
        entries, failure = client.lookup(addresses)
        refused = 0
        for address, entry in entries.items():
            self._found[address] = whatoblock_api.fields(entry)
            refused += entry.get("error") in ("quota_exhausted", "unavailable")
        if refused:
            self.write_warning(
                "whatoblock could not check {} addresses (quota_exhausted or unavailable). "
                "They have no verdict.",
                refused,
            )
        self.logger.info(
            "whatoblock: %d addresses, %d answered, %d requests so far",
            len(addresses),
            len(entries),
            client.requests,
        )
        if failure:
            self._fail(failure.summary, str(failure))

    def _fail(self, status, reason):
        self._failure = status
        self.write_warning(
            "whatoblock lookups stopped ({}). Events without an answer have no verdict.", reason
        )

    def _get_client(self):
        if self._client is None:
            self._client = whatoblock_api.Client(
                api_key=self._api_key(),
                user_agent=f"whatoblock-splunk/{VERSION}",
                batch_size=self.batch_size,
            )
        return self._client

    def _api_key(self):
        try:
            response = self.service.get(CREDENTIAL, owner="nobody", app=APP, output_mode="json")
        except HTTPError as err:
            raise MissingKey(
                f"cannot read the API key from storage/passwords (HTTP {err.status}), "
                "see the TA-whatoblock README"
            ) from err
        entry = json.loads(response.body.read())["entry"][0]
        return entry["content"]["clear_password"].strip()


dispatch(WhatoblockCommand, sys.argv, sys.stdin, sys.stdout, __name__)
