# whatoblock blocklist feeds for OpenSearch Security Analytics

`whatoblock-opensearch-feed` keeps a threat intelligence source of
[OpenSearch Security Analytics](https://docs.opensearch.org/latest/security-analytics/threat-intelligence/index/)
in step with one of your whatoblock blocklist feeds. A threat intelligence scan then raises a finding and an
alert for each log document whose address field holds an address of the feed.

Run it from cron every hour. Each run downloads the feed, and when it changed, uploads its addresses as the
IOCs of the source. The upload replaces the IOCs, so an address that left the feed stops matching.

## Why a feed and not lookups

OpenSearch has no ingest processor that calls an HTTP API, and Data Prepper has none either, so the IP
Intelligence API cannot enrich documents as they arrive. Security Analytics matches log fields against IOCs it
holds itself. A blocklist feed is that list of addresses, rebuilt every hour from the settings you saved.

Security Analytics can download a source from a URL on a schedule only for its built in feeds: since
OpenSearch 3.7 a `URL_DOWNLOAD` source cannot be created through the REST API, and it never sent request
headers. This tool uploads the feed as an `IOC_UPLOAD` source through the REST API instead.

## Requirements

- OpenSearch 3.x with the Security Analytics plugin, which the default distribution includes. Tested with
  OpenSearch 3.10.1 and OpenSearch Dashboards 3.10.0 in December 2026. Version 1.0.1 was tested again with
  OpenSearch 3.10.1 against a mock feed.
- Python 3.9 or later with `requests` 2.28 or later, on any host that reaches both the whatoblock API and
  OpenSearch.
- A blocklist feed saved in the blocklist builder with the format Plain IP list and without /24 aggregation.
  OpenSearch matches single addresses only: the tool leaves network entries out and says how many.
- A whatoblock API key, any key from your profile.
- An OpenSearch user that may manage threat intelligence sources, such as one with the
  `security_analytics_full_access` role.

## Install

```sh
install -m 755 whatoblock-opensearch-feed.py /usr/local/bin/whatoblock-opensearch-feed
install -d -m 700 /etc/whatoblock /var/lib/whatoblock-opensearch
install -m 600 /dev/null /etc/whatoblock/api-key
vi /etc/whatoblock/api-key
```

Run it once by hand with your feed code, the Endpoint ID of the feed in the builder:

```sh
OPENSEARCH_USERNAME=whatoblock OPENSEARCH_PASSWORD=password \
  whatoblock-opensearch-feed bl-a1b2c3d4e5f6 --opensearch https://opensearch.example.org:9200 \
  --ca-file /etc/whatoblock/opensearch-ca.pem
```

It prints a summary such as
`{"source": "whatoblock bl-a1b2c3d4e5f6", "feed_status": "ready", "changed": true, "iocs": 20007, "networks_left_out": 0, "source_id": "V_X2g6IBDqsWuqK0EcUC"}`.

Then run it every hour, for example from `/etc/cron.d/whatoblock-opensearch`, mode 600 because it holds the
OpenSearch password. Feeds are rebuilt about every hour. A run that finds the feed unchanged gets a short
304 answer and uploads nothing:

```
OPENSEARCH_USERNAME=whatoblock
OPENSEARCH_PASSWORD=password
20 * * * * root /usr/local/bin/whatoblock-opensearch-feed bl-a1b2c3d4e5f6 --opensearch https://opensearch.example.org:9200 --ca-file /etc/whatoblock/opensearch-ca.pem
```

| Option | Default | Meaning |
|---|---|---|
| `--opensearch URL` | `https://localhost:9200` | The OpenSearch REST endpoint |
| `--ca-file PATH` | system authorities | Authority of the OpenSearch certificate |
| `--source-name NAME` | `whatoblock FEED` | Name of the threat intelligence source |
| `--api-key-file PATH` | `/etc/whatoblock/api-key` | File with the whatoblock API key |
| `--state-dir PATH` | `/var/lib/whatoblock-opensearch` | Where the ETag of the last upload and the source id are kept |

For several feeds, run it once per feed. Each feed gets its own source.

## Set up the scan

The source appears in OpenSearch Dashboards under Security Analytics, Threat intelligence. Under Scan
configuration choose the indices and the fields that hold source addresses, for IPv4 and IPv6, and the
severity of the alerts. The same through the REST API, for an index pattern `logs-*` with the address in
`source.ip`:

```sh
curl -u admin --cacert opensearch-ca.pem -H 'Content-Type: application/json' \
  -X POST https://opensearch.example.org:9200/_plugins/_security_analytics/threat_intel/monitors -d '{
  "name": "Threat intelligence scan",
  "enabled": true,
  "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
  "indices": ["logs-*"],
  "per_ioc_type_scan_input_list": [
    {"ioc_type": "ipv4-addr", "index_to_fields_map": {"logs-*": ["source.ip"]}},
    {"ioc_type": "ipv6-addr", "index_to_fields_map": {"logs-*": ["source.ip"]}}
  ],
  "triggers": [{"name": "whatoblock match", "severity": "1", "data_sources": ["logs-*"],
                "ioc_types": ["ipv4-addr", "ipv6-addr"], "actions": []}]
}'
```

The scan checks the documents indexed after it was created, every minute. Findings are under Security
Analytics, Findings, with the address and the source that listed it, and alerts under Alerts.

## What the feed becomes

Every address of the feed becomes one IOC of the type `ipv4-addr` or `ipv6-addr`, with the severity `high`,
the label `whatoblock` and the description `whatoblock blocklist feed` and its code. Which addresses the feed
lists, and for how long, is set by the feed's settings in the builder, not by this tool.

## Limits and caveats

- Matching is exact: a document matches only when its field holds an address of the feed. Network entries
  of an aggregated feed never match, so the tool leaves them out.
- Security Analytics has no expiry per IOC. An address stays an IOC until an upload without it: until the
  next run after it left the feed. If the tool stops running, the source keeps its last IOCs.
- A feed without entries removes the source, because OpenSearch refuses a source without IOCs. The next run
  with entries creates it again.
- After each upload OpenSearch keeps the previous IOC index too, two per source by default
  (`plugins.security_analytics.ioc.max_indices_per_alias`). Scans read only the current one.
- In our lab a feed of 150.000 addresses uploaded in 8 seconds. The upload is one request: keep
  `http.max_content_length` of OpenSearch, 100 MB by default, above about 200 bytes an address.
- An answer that is not a feed leaves the source as it was and exits with status 2: a refused key, an error,
  a redirect, or a body that is not a plain feed, such as a feed saved in another format or an HTML page. The
  tool never follows a redirect, so the key goes to the API host only. An empty body counts as an empty feed
  only when the API says the feed has no entries.
- A download that times out or cannot connect, and a failed upload, exit with status 1. The source keeps its
  IOCs and the next run tries again.

## Troubleshooting

- `feed not downloaded ... 401 invalid_api_key`: the key in the key file is wrong or was deleted.
- `feed not downloaded ... 404 feed_not_found`: the feed code is wrong, or the feed belongs to another
  account.
- `not_a_plain_feed`: the feed is saved in another format. Choose Plain IP list for it in the builder. Or a
  proxy between this host and the API answered with its own page.
- `redirect_not_followed`: something between this host and the API redirects the request. The API itself
  never redirects a feed download.
- `upload to OpenSearch failed: 403`: the OpenSearch user may not write threat intelligence sources.
- `SSLError` or `certificate verify failed`: pass the authority of the OpenSearch certificate with
  `--ca-file`.
- `networks left out`: turn off /24 aggregation for the feed in the builder.
- No findings: the scan only reads documents indexed after it was created, and only the fields you mapped.
  Check that the field holds the address alone. Our lab used a field of the type `ip`.

## Changes

- 1.0.1 (December 2026): redirects are not followed. A body that is not a plain feed never replaces or removes
  the source. An error answer with an unexpected body ends with status 2 instead of a crash. The tests use
  documentation addresses only.
- 1.0.0 (December 2026): first release.

## Tests

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements-test.txt
.venv/bin/pytest
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

The tests run offline against answers recorded from OpenSearch 3.10.1 in December 2026.
