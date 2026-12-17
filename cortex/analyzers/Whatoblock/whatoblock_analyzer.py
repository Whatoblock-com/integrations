#!/usr/bin/env python3
"""Cortex analyzer for the whatoblock IP Intelligence API.

The taxonomy level follows the verdict, never the score: malicious, suspicious, safe for a known service and
info for an address that was not seen. A lookup that fails ends the job as a failure, so TheHive never shows
a safe or info result for an address that was not checked.
"""

import ipaddress
import time

import requests
from cortexutils.analyzer import Analyzer

API_URL = "https://api.whatoblock.com/v1/ip/"
USER_AGENT = "whatoblock-cortex/1.0"
TIMEOUT = 30
MAX_RETRY_AFTER = 60
RETRY_CODES = ("rate_limited", "unavailable")
# For a refusal without a JSON body, such as one from a proxy on the way.
DEFAULT_CODES = {429: "rate_limited", 502: "unavailable", 503: "unavailable", 504: "unavailable"}
LEVELS = {"malicious": "malicious", "suspicious": "suspicious", "known_service": "safe", "not_seen": "info"}
NAMESPACE = "Whatoblock"


class WhatoblockAnalyzer(Analyzer):
    def __init__(self, job_directory=None):
        super().__init__(job_directory)
        self.api_key = str(self.get_param("config.key") or "").strip()
        if not self.api_key:
            self.error("The whatoblock API key is missing from the analyzer configuration")

    def run(self):
        if self.data_type != "ip":
            self.error(f"Unsupported data type {self.data_type}: this analyzer looks up IP addresses")
        ip = str(self.get_data()).strip()
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            address = None
        # TheHive accepts values such as 999.1.1.1 or a network as ip observables, and Python accepts a zone id.
        if address is None or "%" in ip:
            self.error(f"Not a single IP address: {ip[:64]}")
        self.report(self.lookup(str(address)))

    def lookup(self, ip):
        headers = {"X-API-Key": self.api_key, "Accept": "application/json", "User-Agent": USER_AGENT}
        retried = False
        while True:
            try:
                response = requests.get(API_URL + ip, headers=headers, timeout=TIMEOUT)
            except requests.RequestException as exc:
                if retried:
                    self.error(f"whatoblock API not reachable ({type(exc).__name__})")
                retried = True
                continue
            try:
                body = response.json()
            except ValueError:
                body = None
            status = response.status_code
            if status == 200:
                if not isinstance(body, dict) or body.get("verdict") not in LEVELS:
                    self.error("whatoblock API sent an answer without a verdict")
                return body
            body = body if isinstance(body, dict) else {}
            code = body.get("code") or DEFAULT_CODES.get(status, str(status))
            wait = retry_after(response)
            if not retried and code in RETRY_CODES and wait <= MAX_RETRY_AFTER:
                retried = True
                time.sleep(wait)
                continue
            message = str(body.get("message") or "")[:200]
            self.error(f"whatoblock API {status} {code}" + (f": {message}" if message else ""))

    def summary(self, raw):
        verdict = raw["verdict"]
        level = LEVELS[verdict]
        taxonomies = [
            self.build_taxonomy(level, NAMESPACE, "verdict", verdict),
            self.build_taxonomy(level, NAMESPACE, "score", raw.get("score", 0)),
        ]
        if raw.get("reasons"):
            taxonomies.append(self.build_taxonomy(level, NAMESPACE, "reasons", ", ".join(raw["reasons"])))
        return {"taxonomies": taxonomies}

    def artifacts(self, raw):
        c2 = raw.get("c2") or {}
        artifacts = []
        # An address that served its own payload lists itself among the addresses it downloaded from.
        for source in dict.fromkeys(c2.get("downloads_from") or []):
            if source != raw.get("ip"):
                artifacts.append(self.build_artifact("ip", source, tags=["whatoblock:c2-download-source"]))
        # A sample is listed once for each C2 that served it.
        for sha256 in dict.fromkeys(s["sha256"] for s in c2.get("samples") or [] if s.get("sha256")):
            artifacts.append(self.build_artifact("hash", sha256, tags=["whatoblock:c2-sample"]))
        return artifacts


def retry_after(response):
    try:
        return max(int(response.headers.get("Retry-After", "1")), 0)
    except ValueError:
        return MAX_RETRY_AFTER + 1


if __name__ == "__main__":
    WhatoblockAnalyzer().run()
