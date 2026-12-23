"""Generating search command: | whatoblockcheck

Tests the stored API key with one request that the API never counts, and shows the allowance left.
"""

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

from splunklib.searchcommands import Configuration, GeneratingCommand, dispatch  # noqa: E402

import whatoblock_api  # noqa: E402
import whatoblock_key  # noqa: E402

MESSAGES = {
    "unauthorized": "The API refused the key. Copy it again from your whatoblock profile.",
    "forbidden": "The API refused access for this account.",
    "access_denied": "The API refused requests from this search head's address.",
    "redirect": "Something on the way redirected the request. It was not followed.",
    "tls": "The certificate of api.whatoblock.com could not be verified.",
    "network": "The search head could not reach api.whatoblock.com.",
}
RATE_HEADERS = (
    ("X-RateLimit-Limit", "wtb_allowance"),
    ("X-RateLimit-Remaining", "wtb_allowance_left"),
    ("X-RateLimit-Reset", "wtb_allowance_reset"),
    ("X-RateLimit-Hourly-Limit", "wtb_hourly_limit"),
    ("X-RateLimit-Hourly-Remaining", "wtb_hourly_left"),
)


@Configuration(distributed=False)
class WhatoblockCheckCommand(GeneratingCommand):
    def generate(self):
        row = {"_time": time.time(), "wtb_status": "ok", "wtb_message": "The API key works."}
        try:
            client = whatoblock_api.Client(
                api_key=whatoblock_key.read(self.service),
                user_agent=f"whatoblock-splunk/{whatoblock_key.VERSION}",
                holds=whatoblock_key.holds(),
            )
            headers = client.check()
        except whatoblock_key.MissingKey as err:
            row.update(wtb_status="failed no_api_key", wtb_message=str(err))
        except whatoblock_api.LookupFailed as err:
            message = MESSAGES.get(err.code, err.message)
            if err.message.startswith("answer to an earlier request"):
                message += f" No request was sent ({err.message})."
            row.update(wtb_status=err.summary, wtb_message=message)
        else:
            for header, name in RATE_HEADERS:
                value = headers.get(header)
                if value and value.isdigit():
                    row[name] = int(value)
            if "wtb_allowance_reset" in row:
                reset = time.gmtime(row["wtb_allowance_reset"])
                row["wtb_allowance_reset"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", reset)
        yield row


if __name__ == "__main__":
    dispatch(WhatoblockCheckCommand, sys.argv, sys.stdin, sys.stdout, __name__)
