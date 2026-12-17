### Whatoblock_IPLookup

Looks up an IP address in the [whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api)
and returns its verdict, score, reasons, `valid_until` and the evidence behind them as the full report.

The taxonomy level follows the verdict: `malicious` is malicious, `suspicious` is suspicious, `known_service` is
safe and `not_seen` is info. Taxonomies: `Whatoblock:verdict`, `Whatoblock:score` and `Whatoblock:reasons`.

C2 download sources (`ip`) and linked malware samples (`hash`, SHA256) are returned as artifacts.

A lookup that fails (wrong key, used up allowance, rate limit, service unavailable, not an IP address) ends the
job as a failure, never as a safe or info result.

#### Requirements

A whatoblock API key, set as `key` when you enable the analyzer. Any key from your profile works.

#### Configuration notes

Cortex keeps job results for 10 minutes by default (`cache.job`) and answers a new run of the same observable in
that time with the earlier report. Set the analyzer's job cache to 0 or a few minutes. Every lookup counts against
your daily allowance, so set a rate limit that matches it.
