"""Streaming search command: ... | whatoblock field=src_ip

Adds the whatoblock IP Intelligence verdict of the address in a field to each event. The distinct
addresses of each chunk are looked up in batches, and each address once per search.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

from splunklib.searchcommands import (  # noqa: E402
    Configuration,
    Option,
    StreamingCommand,
    dispatch,
    validators,
)

import whatoblock_api  # noqa: E402
import whatoblock_key  # noqa: E402


# Runs on the search head only, so the key and the outbound connection are needed there alone.
@Configuration(distributed=False)
class WhatoblockCommand(StreamingCommand):
    field = Option(require=True, validate=validators.Fieldname(), doc="Field holding the address")
    batch_size = Option(
        require=False,
        default=whatoblock_api.DEFAULT_BATCH_SIZE,
        validate=validators.Integer(1, whatoblock_api.MAX_BATCH_SIZE),
        doc="Addresses per request, up to your plan's maximum",
    )

    def __init__(self):
        super().__init__()
        self._client = None
        self._found = {}
        self._failure = None

    def stream(self, records):
        records = list(records)
        values = [self._value(record) for record in records]
        new = [v for v in dict.fromkeys(values) if v and v not in self._found]
        if new:
            self._lookup(new)
        empty = dict.fromkeys(whatoblock_api.FIELDS)
        for record, value in zip(records, values, strict=True):
            record.update(empty)
            if value:
                record.update(self._found[value])
            yield record

    def _value(self, record):
        value = record.get(self.field)
        if isinstance(value, str):
            return value.strip() or None
        if isinstance(value, list):
            # A multivalue field holds more than one address: it is not looked up.
            return "\n".join(map(str, value)) or None
        return None

    def _lookup(self, values):
        local = whatoblock_api.fields(whatoblock_api.LOCAL_ANSWER)
        addresses = {}
        for value in values:
            address = whatoblock_api.canonical(value)
            if address is None:
                self._found[value] = {"wtb_status": "invalid_ip"}
            elif whatoblock_api.is_local(address):
                self._found[value] = local
            elif address in self._found:
                self._found[value] = self._found[address]
            else:
                addresses.setdefault(address, []).append(value)
        if addresses and not self._failure:
            self._query(list(addresses))
        for address, spellings in addresses.items():
            # Without an answer an address gets no verdict, never a clean one.
            answer = self._found.setdefault(
                address, {"wtb_status": self._failure or "not_answered"}
            )
            for value in spellings:
                self._found[value] = answer

    def _query(self, addresses):
        try:
            client = self._get_client()
        except whatoblock_key.MissingKey as err:
            self._fail("failed no_api_key", str(err).rstrip("."))
            return
        entries, failure = client.lookup(addresses)
        refused = {}
        for address, entry in entries.items():
            self._found[address] = whatoblock_api.fields(entry)
            if "verdict" not in entry:
                refused[entry["error"]] = refused.get(entry["error"], 0) + 1
        if refused:
            self.write_warning(
                "whatoblock could not check {} addresses ({}). They have no verdict.",
                sum(refused.values()),
                ", ".join(f"{n} {code}" for code, n in sorted(refused.items())),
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
                api_key=whatoblock_key.read(self.service),
                user_agent=f"whatoblock-splunk/{whatoblock_key.VERSION}",
                batch_size=self.batch_size,
                holds=whatoblock_key.holds(),
            )
        return self._client


if __name__ == "__main__":
    dispatch(WhatoblockCommand, sys.argv, sys.stdin, sys.stdout, __name__)
