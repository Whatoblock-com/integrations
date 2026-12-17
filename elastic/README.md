# whatoblock IP Intelligence for Elastic Security

`whatoblock-elastic-sync` takes the public source addresses of your recent events, looks them up in the
[whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api) in batches and keeps
one ECS threat indicator per malicious address in the index `whatoblock-indicators`. Two indicator match
rules in `rules/whatoblock-rules.ndjson` alert on events to or from those addresses.

Each indicator has the address as its document id. A later lookup replaces it, and when the verdict drops
or its `valid_until` passes, the indicator is deleted. An address the API could not check keeps what it
had, so an outage or a used up allowance never makes an address look clean.

## Why a script and not an Elastic Agent integration

- The addresses worth looking up are the ones in your own events. An Agent integration can poll an API on
  a schedule, but it cannot ask Elasticsearch which addresses your events hold.
- An indicator has to be replaced or removed when its verdict changes. Integrations write to data streams,
  which only append, and need a latest transform to hide old documents. A plain index with the address as
  document id does it directly.
- A custom integration package has to be built, uploaded to Fleet and kept in step with each stack
  version. The script runs against any 8.x or 9.x cluster on the Basic license.

## Requirements

- Python 3.10 or later.
- Elasticsearch and Kibana 8.13 or later, or 9.x. Tested with Elasticsearch and Kibana 9.5.7 on the Basic
  license and the Python client 9.6.2 in December 2026.
- The Elasticsearch Python client of the same major version as the cluster. `pip` installs the 9.x client.
  For an 8.x cluster install `elasticsearch>=8.13,<9` first.
- A whatoblock API key. Every address looked up counts as one lookup, also when it is not_seen, so a
  daily allowance covers a small lab at most. See the API plans on the documentation page.

## Install

```sh
python3 -m venv /opt/whatoblock-elastic
/opt/whatoblock-elastic/bin/pip install ./elastic
```

## Configure

1. Create an Elasticsearch API key that can read your events and manage the indicator index. In Kibana,
   Dev Tools:

   ```
   POST /_security/api_key
   {
     "name": "whatoblock-elastic-sync",
     "role_descriptors": {
       "whatoblock_sync": {
         "indices": [
           {"names": ["logs-*"], "privileges": ["read"]},
           {"names": ["whatoblock-indicators"], "privileges": ["create_index", "view_index_metadata", "read", "index", "delete"]}
         ]
       }
     }
   }
   ```

   Add the other index patterns you take addresses from to the first entry. Use the `encoded` value of
   the answer.

2. Put the keys in an environment file only root can read, for example `/etc/whatoblock-elastic.env`:

   ```sh
   ELASTICSEARCH_URL=https://elasticsearch.example.com:9200
   ELASTICSEARCH_API_KEY=encoded-api-key
   # Only when the cluster uses its own certificate authority:
   ELASTICSEARCH_CA_CERTS=/etc/elasticsearch/certs/http_ca.crt
   WHATOBLOCK_API_KEY=your-whatoblock-key
   ```

3. Run it once by hand, then every hour, for example from `/etc/cron.d/whatoblock-elastic`:

   ```sh
   set -a; . /etc/whatoblock-elastic.env; set +a
   /opt/whatoblock-elastic/bin/whatoblock-elastic-sync
   ```

   ```
   20 * * * * root set -a; . /etc/whatoblock-elastic.env; set +a; /opt/whatoblock-elastic/bin/whatoblock-elastic-sync
   ```

   The first run creates the index with its mapping.

4. Import the rules: Security, Rules, Detection rules, Import rules, and choose
   `rules/whatoblock-rules.ndjson`. Or through the API:

   ```sh
   curl -u elastic -H "kbn-xsrf: true" \
     -F file=@rules/whatoblock-rules.ndjson \
     "https://kibana.example.com:5601/api/detection_engine/rules/_import"
   ```

   Both rules are imported disabled. Check their index patterns against where your events are, then
   enable "whatoblock malicious address". Enable "whatoblock suspicious address" only when the sync runs
   with `--include-suspicious`.

5. Optional: add `whatoblock-indicators` to the Kibana advanced setting `securitySolution:defaultThreatIndex`
   (after `logs-ti_*`). Alerts from every rule are then enriched with a matching indicator under
   `threat.enrichments`.

### Options

| Option | Default | Meaning |
|---|---|---|
| `--events PATTERN` | `logs-*` | Index pattern of the events to take addresses from |
| `--field FIELD` | `source.ip` | Address field, repeat for more, for example `--field source.ip --field destination.ip` |
| `--since TIME` | `now-1h` | Events since this time, in Elasticsearch date math |
| `--file PATH` | | Take addresses from a file, one per line, instead of events |
| `--max-addresses N` | `1000` | Look up at most N addresses per run, the most frequent first |
| `--include-suspicious` | off | Also keep suspicious answers as indicators while their `valid_until` lies ahead |
| `--index NAME` | `whatoblock-indicators` | Indicator index |
| `--batch-size N` | `50` | Addresses per request, up to your plan's addresses per request |

Private, reserved and shared addresses are never looked up.

## What each verdict becomes

| Verdict | In Elasticsearch | Rule |
|---|---|---|
| malicious | Indicator with confidence High until its `valid_until` | whatoblock malicious address, high, risk 73 |
| suspicious | With `--include-suspicious`: indicator with confidence Medium while its `valid_until` lies ahead. Otherwise nothing | whatoblock suspicious address, low, risk 21 |
| known_service | Never an indicator. An earlier indicator for the address is deleted | none |
| not_seen | Never an indicator. An earlier indicator for the address is deleted | none |
| not checked | Nothing changes | none |

The `valid_until` of a fresh malicious or suspicious answer always lies ahead. Each run deletes the
indicators whose `valid_until` has passed, so the index only holds verdicts that still apply.

The indicator document holds the ECS fields `event.kind: enrichment`, `event.category: threat`,
`event.type: indicator`, `threat.feed.name`, and under `threat.indicator`: `ip`, `type`, `name`,
`provider`, `confidence`, `description`, `first_seen`, `last_seen`, `modified_at`, `sightings`,
`reference` (the evidence page), `geo.country_iso_code` and `as.*`. The `whatoblock` object adds
`verdict`, `score`, `reasons`, `earlier_reasons`, `valid_until`, `shared_exit` and `tags`.

## Limits and caveats

- An alert copies only `threat.indicator.*` into `threat.enrichments`. The verdict, score, `valid_until`
  and reasons are therefore written into `threat.indicator.description` as well, for example
  `whatoblock malicious, score 88, valid until 2027-01-05T02:00:00Z: c2_server, malicious_behaviour, scanning`.
- ECS has no expiry field. The rules filter on `whatoblock.valid_until > now`, and each run deletes
  indicators whose `valid_until` has passed.
- Do not point an indicator match rule with Elastic's default threat query (`@timestamp >= "now-30d/d"`)
  at this index without a verdict filter: it would match every stored address. Elastic's own
  "Threat Intel IP Address Indicator Match" rule reads `logs-ti_*` and does not see this index.
- An indicator match rule only checks events inside its own look back. The rules run every hour over the
  last 3 hours, so the events that led to a lookup are still matched once the hourly sync has written the
  indicator. If you run the sync less often, raise the rules' additional look back time.
- The rules match `source.ip` and `destination.ip`, but by default only source addresses are looked up.
  Add `--field destination.ip` to catch outbound connections to C2 servers. This looks up every public
  destination, which costs far more lookups.
- Each run looks up every address of the last hour again, as the answers are meant to be reused for an
  hour at most. `--max-addresses` caps the cost of a busy hour.

## Troubleshooting

Exit status 0 means every address was checked. 2 means some were not: the log line names the reason
(`quota_exhausted`, `rate_limited`, `unavailable`, `unauthorized`, `invalid_ip`). Their indicators stay as
they were and the next run tries again. 1 means Elasticsearch refused some indicator writes.

- `413 batch_too_large`: `--batch-size` is above your plan's addresses per request.
- `unauthorized`: check `WHATOBLOCK_API_KEY`.
- `Accept version must be either version 8 or 7`: the Python client is newer than the cluster. Install the
  client of the cluster's major version.
- TLS errors against a self managed cluster: set `ELASTICSEARCH_CA_CERTS`.
- The rule finds nothing: check that `whatoblock-indicators` holds documents with `whatoblock.valid_until`
  in the future, that the rule's index patterns cover your events, and that the events fall inside the
  rule's look back.

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[test]'
.venv/bin/pytest
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

The tests run offline against answers recorded from the API on 17 December 2026, trimmed to a few
addresses.
The entries refused partway in `batch-quota-partway.json` follow the documented shape, as no
recording of one exists.
