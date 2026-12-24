# whatoblock IP Intelligence for Wazuh 5

Checks the source addresses of Wazuh 5 findings against the
[whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api) and turns the verdict
into findings of its own. For Wazuh 4.x use the [wazuh](../wazuh) directory instead.

Wazuh 5.0 removed what the 4.x integration was built on: integratord, the XML rules, CDB lists and
`/var/ossec` on the manager. Its engine only decodes, and the indexer turns events into findings with Sigma
rules. `whatoblock-wazuh5` works with those parts:

- **`install`** loads a custom integration named `whatoblock` into the Content Manager of the Wazuh
  indexer: a decoder, four rules by verdict and a detector that runs them. It promotes them from the draft
  space through test to custom, the path Wazuh gives for custom content.
- **`enrich`, per finding.** Every minute it reads the source addresses of new findings from
  `wazuh-findings-v5-*`, looks up the public ones in batches and appends one JSON line per lookup to
  `/var/log/whatoblock/verdicts.ndjson`. A Wazuh agent reads the file, the decoder turns each line into an
  event, and the rules turn it into a finding by verdict. Each address costs one lookup an hour at most.
- **`rules`, in batches.** Every hour it looks up the source addresses of new findings in the same way and
  keeps the listed ones in Sigma rules, one list per verdict. The rules raise a finding for every later
  event from a listed address, of any integration. No lookup per event, but a new address is listed only
  after the next run.

Use one of `enrich` and `rules`, not both.

## Requirements

- Wazuh 5.0. Tested with Wazuh 5.0.0, the current release (wazuh-docker, single node), and a Wazuh 5.0.0
  agent in December 2026, with both timers running under systemd 257 and Python 3.13 on Debian 13.
- Python 3.9 or later with `requests` 2.28 or later and `PyYAML` 5.4 or later, on a host that reaches the
  Wazuh indexer on port 9200 and `api.whatoblock.com`. For `enrich` that host also runs a Wazuh 5 agent.
- For `install` and `rules`: the indexer `admin` account, or another one allowed to write content through
  the Content Manager, promote it and manage detectors. Our lab used `admin`.
- For `enrich`: an indexer account that may read `wazuh-findings-v5-*` and nothing else (see below).
- A whatoblock API key. Every address looked up counts as one lookup, also when it is not_seen. See the
  API plans on the documentation page for more than a lab.

## Install

On the host that runs the lookups:

```sh
apt install python3-requests python3-yaml
install -m 755 whatoblock-wazuh5.py /usr/local/bin/whatoblock-wazuh5
install -d -m 700 /etc/whatoblock
install -m 600 /dev/null /etc/whatoblock/api-key
vi /etc/whatoblock/api-key
```

Copy the authority of the indexer certificate to `/etc/whatoblock/indexer-ca.pem`. With wazuh-docker it is
`config/root-ca/certs/root-ca.pem` of the deployment directory.

### Load the integration

Run `install` once from this directory, which holds `content/` (`integration.yml`,
`decoders/decoder_whatoblock_0.yml` and `rules/`), with the indexer `admin` account:

```sh
export WAZUH_INDEXER_USERNAME=admin
read -rs WAZUH_INDEXER_PASSWORD && export WAZUH_INDEXER_PASSWORD
python3 whatoblock-wazuh5.py install --indexer https://wazuh-indexer.example.org:9200 --ca-file /etc/whatoblock/indexer-ca.pem
```

It prints the ids it created, such as
`{"integration": "9a73bc03-...", "decoder": "378f2207-...", "detector": "jpzvhKIBZksLqFNC23r6"}`.
Running it again updates the decoder, the rules and the detector, and keeps the schedule, the state and
the triggers you gave the detector.

The manager fetches the custom space from the indexer every two minutes (`analysisd.cm_sync_interval`).
Wait for `Successfully synchronized space 'custom'` in `/var/wazuh-manager/logs/wazuh-manager.log` before
you start `enrich`: lines that arrive earlier are not decoded and are lost.

`install` sets `decoder/whatoblock/0` as the root decoder of the custom space. If the draft policy already
has another root decoder, it stops and changes nothing. Make `decoder/whatoblock/0` a child of your root
decoder in that case.

## Per finding: enrich

1. Create the read only account for the findings, for example in the dashboard's Dev Tools:

   ```text
   PUT _plugins/_security/api/roles/whatoblock_findings_read
   {"index_permissions": [{"index_patterns": ["wazuh-findings-v5-*"], "allowed_actions": ["read"]}]}

   PUT _plugins/_security/api/internalusers/whatoblock
   {"password": "a-long-random-password", "backend_roles": []}

   PUT _plugins/_security/api/rolesmapping/whatoblock_findings_read
   {"users": ["whatoblock"]}
   ```

2. Put its login in `/etc/whatoblock/wazuh5-enrich.env`, mode 600:

   ```text
   WAZUH_INDEXER_USERNAME=whatoblock
   WAZUH_INDEXER_PASSWORD=a-long-random-password
   ```

3. Add the `<localfile>` block of `agent-localfile.xml` to `/var/ossec/etc/ossec.conf` of the agent on
   this host and restart the agent:

   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>/var/log/whatoblock/verdicts.ndjson</location>
   </localfile>
   ```

   Do this before the timer starts: an agent that gets the block when the file already exists reads only
   the lines written after its restart.

4. Install the units, set your indexer address in `ExecStart` of the service, and start the timer:

   ```sh
   install -d -m 750 /var/log/whatoblock
   install -m 644 systemd/whatoblock-wazuh5-enrich.service systemd/whatoblock-wazuh5-enrich.timer /etc/systemd/system/
   install -m 644 logrotate-whatoblock-wazuh5 /etc/logrotate.d/whatoblock-wazuh5
   systemctl daemon-reload
   systemctl enable --now whatoblock-wazuh5-enrich.timer
   ```

Each run reads the findings stamped since ten minutes before the end of the last run, because findings
carry the time of their event and are written a minute or two after it. Addresses go to the API in
batches of 50, sent at least 1,1 seconds apart. A rate limit or a 502, 503 or 504 answer is tried
twice more after its `Retry-After` (up to 60 seconds), and a batch that still fails leaves its
addresses and the rest as not checked for the next run. A batch refused as too large (413) is split in
half and sent again, down to single addresses. Redirects are never followed, so the key goes to the API
host only: a 3xx answer is an error such as `http_301`. It prints a summary such as
`{"looked_up": 4, "verdicts": {"malicious": 1, "suspicious": 1, "known_service": 1, "not_seen": 1}, "not_checked": 0, "errors": []}`,
which `journalctl -u whatoblock-wazuh5-enrich` shows. Answers are kept in
`/var/lib/whatoblock-wazuh5/enrich.json`.

### What each verdict becomes

| Verdict | Finding | Level |
|---|---|---|
| malicious, while its `valid_until` lies ahead | `whatoblock: malicious address 203.0.113.96` | high |
| suspicious, while its `valid_until` lies ahead | `whatoblock: suspicious address 203.0.113.64` | medium |
| known_service | `whatoblock: known service 198.51.100.11` | informational |
| not_seen | none, the event is kept | |
| the lookup failed | `whatoblock: address 203.0.113.64 not checked` | low |

Answers come from the latest snapshot of the API, so a fresh answer's `valid_until` can have passed
already. A malicious or suspicious answer whose `valid_until` has passed gets the tag
`whatoblock:expired` and no finding. A failed lookup is written once, and the address is tried again on
every run for a day. An answer that is not what the API sends is written as not checked
(`bad_response`) and asked for again only when a finding names it an hour later or more.

Addresses that are not globally routable are not looked up. The script judges them by the same table as
the API: private, shared, loopback, link local, multicast, reserved, benchmarking and documentation
ranges, and IPv6 outside `2000::/3`. An IPv4 address written as IPv6 (`::ffff:192.0.2.1`) is looked up
as IPv4, and so is the IPv4 address inside a NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`) or Teredo
(`2001::/32`) address. All spellings of one address share one lookup an hour. An address with a zone
(`fe80::1%eth0`) is skipped, as the API refuses it.

The findings go to `wazuh-findings-v5-security` and their event to `wazuh-events-v5-security`, with:

| Field | Holds |
|---|---|
| `message` | `203.0.113.96 is malicious until 2027-01-05T02:00:00Z: c2_server, malicious_behaviour, scanning` |
| `tags` | `whatoblock`, and `whatoblock:<verdict>`, `whatoblock:not_checked` or `whatoblock:expired` |
| `threat.indicator.ip`, `related.ip` | the address |
| `threat.indicator.type` | `ipv4-addr` or `ipv6-addr` |
| `threat.indicator.description` | the reasons, such as `c2_server, malicious_behaviour, scanning` |
| `threat.indicator.first_seen`, `threat.indicator.last_seen` | from the answer |
| `threat.indicator.geo.country_iso_code`, `threat.indicator.as.number`, `threat.indicator.as.organization.name` | from the answer |
| `threat.indicator.reference` | the evidence page |
| `threat.indicator.provider`, `threat.feed.name` | `whatoblock.com`, `whatoblock` |
| `event.kind`, `event.category`, `event.type`, `event.action` | `enrichment`, `threat`, `indicator`, `ip-lookup` |
| `event.outcome`, `event.reason` | `success`, or `failure` and the error code |
| `event.original` | the whole line: verdict, score, reasons, earlier_reasons, valid_until, shared_exit, usage, tags |

To see what whatoblock said about the source of a finding, search the findings for
`threat.indicator.ip` or `related.ip` with its `source.ip`.

## In batches: rules

1. Put the `admin` login, or that of another account allowed to promote content and manage detectors, in
   `/etc/whatoblock/wazuh5-rules.env`, mode 600, as above.
2. Install the units, set your indexer address in `ExecStart`, and start the timer:

   ```sh
   install -m 644 systemd/whatoblock-wazuh5-rules.service systemd/whatoblock-wazuh5-rules.timer /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now whatoblock-wazuh5-rules.timer
   ```

Each run looks up the addresses of new findings that were not looked up in the last hour, writes the list
rules into the draft space, promotes only its own changes to test and custom, and points the detector at
them. A run that changes no list promotes nothing. It prints a summary such as
`{"looked_up": 4, "verdicts": {...}, "not_checked": 0, "errors": [], "listed": 4, "list_rules": 3, "rules_changed": 3}`. Answers are kept in
`/var/lib/whatoblock-wazuh5/rules.json`.

| Verdict | Listed | Finding on each event from the address | Level |
|---|---|---|---|
| malicious | until its `valid_until` | `whatoblock list: malicious source 203.0.113.96` | high |
| suspicious | while its `valid_until` lies ahead | `whatoblock list: suspicious source 203.0.113.64` | medium |
| known_service | for a day after the lookup | `whatoblock list: known service 198.51.100.11` | informational |
| not_seen | no | none | |
| not checked | the earlier entry stays and the next run tries again. After `bad_response` the address is asked for again only when a finding or `--file` names it an hour later or more | | |

The rules match `source.ip` of the events in every `wazuh-events-v5-*` data stream but unclassified, and
their findings go to the findings data stream of the event, next to the findings of the standard rules.

### Options

| Option | Default | Meaning |
|---|---|---|
| `--indexer URL` | `https://localhost:9200` | The Wazuh indexer |
| `--ca-file PATH` | system authorities | Authority of the indexer certificate |
| `--field FIELD` | `source.ip` | Address field of the findings, repeat for more |
| `--min-level LEVEL` | `low` | Look up the addresses of findings of this level and above |
| `--batch-size N` | `50` | Addresses per request, up to your plan's addresses per request |
| `--api-url URL` | `https://api.whatoblock.com` | The API address, https only (plain http only for a local stand in on localhost) |
| `--file PATH` | | `rules` only: also look up the addresses in this file, one per line |
| `--output PATH` | `/var/log/whatoblock/verdicts.ndjson` | `enrich` only: where the lines go |
| `--api-key-file`, `--state` | `/etc/whatoblock/api-key`, `/var/lib/whatoblock-wazuh5/COMMAND.json` | Where the files are |

## Limits and caveats

- Findings cannot be changed or lowered. A known_service verdict adds an informational finding next to
  the finding it explains, it does not quiet it as the 4.x integration did. A newer verdict for an address
  is a new finding, the earlier one stays: the newest whatoblock finding of an address is the current one.
- The custom space is a policy of its own, and the engine gives it a copy of every event. Its root decoder
  only takes lines that start with `{"whatoblock":`. Every other event stays unclassified there and is not
  indexed twice.
- A list rule holds 250 addresses at most, and longer lists take more rules (`(part 2)` and so on). Each
  rule is compiled into one query string, which the indexer refuses past 32.000 characters
  (`search.query.max_query_string_length`). In our lab a rule of 1.000 addresses compiled to 85.750
  characters: Wazuh accepted it and it never matched, and the only trace was an error in the indexer log.
- Every list rule is evaluated for each new event of the seven event data streams. Keep `--min-level` and
  `--field` narrow when your findings hold many distinct addresses.
- A KVDB cannot carry the lists: decoders of the custom space cannot be children of the standard decoders
  that decode your logs. Promoting one fails with `Parent 'decoder/system-auth/0' does not exist`.
- The score is not mapped to a field. It is in `event.original`, and nothing should act on it: act on the
  verdict.
- Detectors run every minute or two and do not go back: events indexed while the `whatoblock` detector is
  disabled never get a finding.
- When the allowance is used up, lookups stop until it resets and every new address is written as not
  checked meanwhile. Your plan also limits the addresses per hour, see the
  [API documentation](https://whatoblock.com/documentation/ip-lookup-api). Addresses past it are written
  as not checked with `rate_limited`.
- List rules stay in the custom space when the `rules` timer stops. A later `rules` run removes those
  whose addresses are no longer listed, `uninstall` removes them all.

## Troubleshooting

- No `whatoblock` events at all: check that the manager synchronized the custom space after `install`,
  and that the agent's `ossec.conf` holds the `<localfile>` block. Lines written before the agent got the
  block are not read.
- To see what the decoder and the rules make of a line, send it to the Content Manager logtest:
  `POST _plugins/_content_manager/logtest` with `{"integration": "<integration id>", "space": "test", "queue": 1, "location": "/var/log/whatoblock/verdicts.ndjson", "event": "<the line>", "trace_level": "NONE"}`.
- `403` on `wazuh-findings-v5-*/_search`: the account of `enrich` lacks the read permission on the findings.
- `install` stops with `another root decoder`: see Load the integration above.
- List findings missing: look for `Query string length exceeds` in the indexer log.
- Exit status 2 means some addresses were not checked (the summary lists the errors), 1 that the indexer
  refused a request or could not be reached, 3 that another run of the same command was still going. A
  failed `rules` run is completed by the next one.
- `413 batch_too_large`: `--batch-size` is above your plan's addresses per request. Batches are split
  until they fit, which takes more requests: lower `--batch-size`.

## Upgrade from 1.0.0

Install the new `whatoblock-wazuh5.py` in place of the old one and run `install` again from the new
directory, as above. It updates the decoder and the rules in place, keeps the ids, the detector
settings and the state files, and promotes the changes. The decoder file moved to
`content/decoders/decoder_whatoblock_0.yml`.

## Uninstall

1. Stop the timers and remove the units. systemctl names a timer you never installed as not loaded,
   and stops the other one all the same:

   ```sh
   systemctl disable --now whatoblock-wazuh5-enrich.timer whatoblock-wazuh5-rules.timer
   rm -f /etc/systemd/system/whatoblock-wazuh5-* /etc/logrotate.d/whatoblock-wazuh5
   systemctl daemon-reload
   ```

2. Remove the detector, the rules (the list rules of `rules` too), the decoder and the integration
   from the Content Manager, with the account used for `install`:

   ```sh
   python3 whatoblock-wazuh5.py uninstall --indexer https://wazuh-indexer.example.org:9200 --ca-file /etc/whatoblock/indexer-ca.pem
   ```

   It clears the root decoder of the custom space when it is `decoder/whatoblock/0`, and promotes the
   removal to test and custom. The manager drops the custom space at its next synchronization.

3. Remove the `<localfile>` block from the agent, the files and the indexer account:

   ```sh
   rm -rf /usr/local/bin/whatoblock-wazuh5 /etc/whatoblock /var/lib/whatoblock-wazuh5 /var/log/whatoblock
   ```

   and `DELETE _plugins/_security/api/internalusers/whatoblock` with its role and role mapping.

## Tests

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements-test.txt
.venv/bin/pytest
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

The tests run offline against API answers recorded on 17 December 2026 and against indexer answers
recorded from Wazuh 5.0.0 the same day. In the API answers, the addresses are documentation addresses
and the sample hashes are placeholders. The Content Manager is played by an in memory stand in that keeps
the draft, test and custom spaces apart.
