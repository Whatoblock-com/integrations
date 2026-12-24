# whatoblock IP Intelligence for TheHive with Cortex

A [Cortex](https://github.com/TheHive-Project/Cortex) analyzer that looks up an `ip` observable in the
[whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api). TheHive shows the verdict as
taxonomies on the observable and the whole answer as the report.

The layout follows [Cortex-Analyzers](https://github.com/TheHive-Project/Cortex-Analyzers):

- `analyzers/Whatoblock/`: the flavor `Whatoblock_IPLookup.json`, the program `whatoblock_analyzer.py`
  (built on `cortexutils`), `requirements.txt`, a `Dockerfile` for the Docker job runner, the logo, a sample of
  the long report and the analyzer's README.
- `thehive-templates/Whatoblock_IPLookup_1_0/`: the short and long report templates for TheHive.

## Requirements

- Cortex with the Docker job runner, or the process job runner and Python 3.10 or later on the Cortex host.
- Tested with Cortex 4.2.0-2 (Docker and process job runners) and TheHive 6.0.0-3 in December 2026.
- A whatoblock API key. Any key from your profile works.

## Install

1. Copy `analyzers/Whatoblock` into a folder listed in `analyzer.urls` of Cortex's `application.conf`, for example
   `/opt/cortexneurons/analyzers/Whatoblock`.
2. With the Docker job runner, build the image the flavor names, on every host that runs Cortex jobs:

   ```sh
   docker build -t localhost/whatoblock-iplookup:1.0 /opt/cortexneurons/analyzers/Whatoblock
   ```

   To use your own registry, push the image there and change `dockerImage` in `Whatoblock_IPLookup.json`.

   With the process job runner, install the requirements for the Python that runs the analyzer instead:
   `pip install -r /opt/cortexneurons/analyzers/Whatoblock/requirements.txt`, and remove the `dockerImage` line
   from `Whatoblock_IPLookup.json`.
3. Make Cortex read the analyzer folder again: restart Cortex, or as a superadmin call
   `POST /api/analyzerdefinition/scan`. A new local analyzer does not show up before that.
4. In Cortex, open Organization, Analyzers, find `Whatoblock_IPLookup_1_0`, enable it and set `key` to your API key.
   Set the job cache and the rate limit there as described below.
5. In TheHive, import the report templates as an admin: zip the `Whatoblock_IPLookup_1_0` folder from
   `thehive-templates` and import it under Entities management, Analyzer templates, Import templates archive.
   Without the templates TheHive still shows the taxonomies, and the report as raw JSON.

A first test that does not use the allowance: run the analyzer on the documentation address `192.0.2.1`. The
answer is `not_seen` with the reason `not_globally_routable`.

## What each verdict becomes

| Verdict | Taxonomy level |
| --- | --- |
| `malicious` | malicious |
| `suspicious` | suspicious |
| `known_service` | safe |
| `not_seen` | info |

The taxonomies are `Whatoblock:verdict`, `Whatoblock:reasons` when the answer has reasons, and `Whatoblock:score`
for a malicious or suspicious address, all at the level of the verdict. The score only ranks addresses within one
verdict and is 0 for the other two, so the level never comes from it.

The report holds the full answer: reasons and earlier reasons, `valid_until`, first and last seen, the window the
answer covers, network, known bots and networks, C2 links, behaviour tags, CVE tags, ports and a link to the
evidence page (IPv4 only).

C2 download sources come back as `ip` artifacts tagged `whatoblock:c2-download-source`, and linked malware samples
as `hash` artifacts (SHA256) tagged `whatoblock:c2-sample`. TheHive offers them for import as new observables. An
address that served its own payload is not offered again.

## Limits and caveats

- Job cache: Cortex keeps job results for 10 minutes by default (`cache.job` in `application.conf`) and answers a
  new run of the same observable in that time with the earlier report, without a lookup. Set the analyzer's job
  cache, in minutes, to 0 to always look up, or to a few minutes. Failed jobs are never served from the cache.
- Tags: the analyzer adds no tags to the observable. A tag added with the `AddTagToArtifact` operation is never
  removed by a later run, so a malicious tag would stay after the verdict drops. Rely on the taxonomies, which
  show the verdict of the latest successful run. A failed run leaves them as they were.
- Expiry: TheHive has no expiry for an observable. `valid_until` is only in the report: the verdict holds until
  then. It can already have passed when the API answers from an older snapshot, and it passes while a report
  stays in TheHive, so run the analyzer again before you act on an older result.
- Allowance: every run on a public address counts as one lookup, also when the answer is `not_seen`. The included
  allowance is 25 to 100 lookups a day. Use the analyzer's rate limit (for example 50 per Day) so automatic runs
  from playbooks do not use the day up, and use an API plan for regular enrichment.
- Hourly limit: your plan also limits the addresses per hour, see the
  [API documentation](https://whatoblock.com/documentation/ip-lookup-api). Past it jobs fail with
  `429 rate_limited` until the hour has room again. Run them again later.
- Failures: a wrong key, a used up allowance (`quota_exhausted`), a rate limit, an unavailable API, a redirect or
  an answer that is not the expected JSON ends the job as a failure with the reason. A `rate_limited` answer, or a
  503 with `Retry-After`, is tried once more after `Retry-After` when that is 60 seconds or less. `quota_exhausted`
  is never waited out, and a 5xx without `Retry-After` is not retried. A connection attempt that timed out is
  tried once more, every other connection error and a lookup that timed out are not. Both attempts carry the same
  `Idempotency-Key`, so the API never counts a retried lookup twice.
- Wrong key: fix it before you run more jobs. Repeated refused keys can block the client address for a while, and
  that address may be shared by every Cortex worker behind the same NAT.
- Input: TheHive accepts values such as `999.1.1.1` or a network as `ip` observables. The analyzer checks the
  value first and fails the job for anything but a single IPv4 or IPv6 address. Private, loopback, link local,
  shared (CGNAT) and multicast addresses are never sent, also when they are written inside a 6to4, Teredo, NAT64
  or IPv4 compatible IPv6 address. Documentation addresses are sent and answered without counting. An answer for
  another address than the one sent fails the job.
- TLP and PAP: the flavor refuses observables above TLP:AMBER or PAP:AMBER (`max_tlp` and `max_pap` 2), so
  TLP:AMBER+STRICT, TLP:RED and PAP:RED are refused, because the address is sent to the API.
- Proxy and TLS: the analyzer uses the proxy and CA certificate settings of the Cortex analyzer configuration
  (`proxy_https`, `cacerts`). It never follows a redirect, and it reads at most 2 MiB of an answer for at most 60
  seconds.

## Troubleshooting

- `Whatoblock_IPLookup_1_0` is missing in Cortex: check that the folder is under a path in `analyzer.urls`, then
  rescan or restart Cortex.
- The job fails with "Worker cannot be run": the Docker image is missing on the Cortex host, or no job runner fits.
  Build the image, or enable the process runner and install the requirements.
- `whatoblock API answered 401 unauthorized`: the key in the analyzer settings is wrong or was deleted.
- `whatoblock API answered 429 quota_exhausted`: the allowance is used up. The message says when it resets.
- `whatoblock API not reachable (SSLError)`: a proxy on the way inspects TLS. Add its CA certificate to `cacerts`.
- A new run shows the same report as a run a few minutes earlier: that is the job cache, see above.
- The Cortex log shows `Get "http://localhost/v2/": connection refused` with a stack trace before each job: Cortex
  tries to pull the image again before it runs a job (`docker.autoUpdate`), fails for an image that is only local,
  and then runs the local one. The job is not affected. When all your analyzer images are local,
  `docker.autoUpdate = false` stops it.

## Tests

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r analyzers/Whatoblock/requirements.txt pytest ruff
pytest
ruff check . && ruff format --check .
```

The tests run offline against answers recorded from the API in December 2026, with documentation addresses in
place of the real ones.
