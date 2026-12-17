# TA-whatoblock: whatoblock IP Intelligence for Splunk

A Splunk app with one search command, `whatoblock`, that adds the
[whatoblock IP Intelligence](https://whatoblock.com/documentation/ip-lookup-api) verdict of the
address in a field to each event:

```
index=fw | stats count by src_ip | whatoblock field=src_ip
```

The command collects the distinct addresses of each chunk of events, looks them up in batches
(`POST /v1/ip`), and looks up each address only once per search.

## Requirements

- Splunk Enterprise 10.2 or later. The command runs on Python 3.13 (`python.required = 3.13` in
  `commands.conf`), which older versions do not offer. Tested with Splunk Enterprise 10.6.2 in
  December 2026. Splunk Cloud is not tested.
- Outbound HTTPS from the search head to `api.whatoblock.com` on port 443.
- An API key from your whatoblock profile. Every address looked up counts against your allowance,
  also when the answer is `not_seen`. Private addresses, invalid entries and repeats are not
  counted. See [Daily allowance](https://whatoblock.com/documentation/ip-lookup-api).

## Install

Build the package. This puts the Splunk SDK for Python (splunklib 3.0.2) into `bin/lib`, as Splunk
recommends for apps, and needs Python with pip and access to PyPI:

```sh
./build.sh
```

Install `dist/TA-whatoblock-1.0.0.tar.gz` on the search head under Apps, Manage Apps, Install app
from file, or extract it into `$SPLUNK_HOME/etc/apps/` and restart Splunk. In a search head
cluster, deploy it from the deployer. Indexers and forwarders do not need it: the command runs on
the search head only.

## Store the API key

The key goes into Splunk's credential store (`storage/passwords`), which keeps it encrypted, under
realm `whatoblock` and user name `api_key` in the TA-whatoblock app. It is never in a `.conf`
file in clear text. Store it through the REST API of the search head:

```sh
read -rs WHATOBLOCK_API_KEY    # paste the key, then press Enter
printf %s "$WHATOBLOCK_API_KEY" | curl -sk -u admin \
    https://localhost:8089/servicesNS/nobody/TA-whatoblock/storage/passwords \
    -d name=api_key -d realm=whatoblock --data-urlencode password@-
unset WHATOBLOCK_API_KEY
```

curl asks for the admin password. Reading the key from standard input keeps it out of the shell
history and the process list. `-k` accepts splunkd's default self signed certificate: leave it
out if your management port has a trusted one.

To replace the key later, send it to the credential itself:

```sh
printf %s "$WHATOBLOCK_API_KEY" | curl -sk -u admin \
    https://localhost:8089/servicesNS/nobody/TA-whatoblock/storage/passwords/whatoblock%3Aapi_key%3A \
    --data-urlencode password@-
```

### Who can run the command

The command reads the key with the session of the user who runs the search. Splunk lets a role
read stored credentials only with the `list_storage_passwords` capability, which `admin` has and
`user` and `power` do not. Give it to the roles that should run `whatoblock` (Settings, Roles).
That capability lets a role read every stored credential in the apps it can read, so give it to
as few roles as you can, for example one role for the people and scheduled searches that enrich.

## Fields

| Field | Value |
|---|---|
| `wtb_verdict` | `malicious`, `suspicious`, `known_service` or `not_seen`. Empty when the address was not checked |
| `wtb_score` | 0 to 100, ranks addresses within one verdict |
| `wtb_reasons` | Why, as codes such as `c2_server` or `scanning_broad` (multivalue) |
| `wtb_earlier_reasons` | Reasons that no longer make the address malicious, because the evidence is old or it is a Tor exit or shared egress (multivalue) |
| `wtb_last_seen` | Start of the last hour the address was seen |
| `wtb_valid_until` | When the verdict stops holding if nothing new is seen. Empty for `known_service` and `not_seen` |
| `wtb_expired` | `true` when `wtb_valid_until` has passed at search time, `false` when it lies ahead, empty without one |
| `wtb_shared_exit` | `true` when the address worked as a Tor exit or a proxy, so many people may share it |
| `wtb_country` | Country code |
| `wtb_asn` | AS number |
| `wtb_evidence_url` | The address on IP Intelligence. Empty for IPv6 |
| `wtb_status` | `ok` when the address has a verdict, otherwise why not (see Troubleshooting) |

Events whose field is empty get no `wtb_` fields.

## Using the verdict

| Verdict | Suggested use |
|---|---|
| `malicious` | Alert or block until `wtb_valid_until` |
| `suspicious` | Review or lower priority alerts, while `wtb_expired` is `false`. After that it is context only |
| `known_service` | A verified crawler or scanner, a CDN or an allowlisted service: suppress or close the alert |
| `not_seen` | Nothing recorded, which is no proof that the address is clean. Keep your own priority |

Act on the verdict, not on the score alone. The `valid_until` of a fresh malicious or suspicious answer
always lies ahead, so `wtb_expired` is `false` for it. Results you keep, for example in a summary index, are
out of date once `wtb_valid_until` has passed.

An alert search:

```
index=fw action=allowed
| stats count, latest(_time) as last_event by src_ip
| whatoblock field=src_ip
| where wtb_verdict="malicious" OR (wtb_verdict="suspicious" AND wtb_expired="false")
```

Run `stats` (or `dedup`) before `whatoblock`. The command looks up each distinct address of the
search, and it runs on the search head, so every event before it is sent there.

A failed lookup leaves `wtb_verdict` empty, and `stats ... by wtb_verdict` drops those events.
Keep them visible with `fillnull`:

```
... | whatoblock field=src_ip | fillnull value="not checked" wtb_verdict | stats count by wtb_verdict
```

## Limits

- Batch size: 50 addresses per request by default, the maximum of the smallest plan. With an API
  plan that allows more, set it: `whatoblock field=src_ip batch_size=500`. When a batch is larger
  than your plan allows, the command splits it to the size the API names.
- Requests are sent one at a time, at most one a second. A `429 rate_limited` or a
  `503 unavailable` is retried once after the `Retry-After` the API sends, when that is 60 seconds
  or less, and a dropped connection is retried once with the same `Idempotency-Key`, so it is not
  counted twice.
- `429 quota_exhausted` is never waited out. After any failed request the command stops looking
  up for the rest of the search, and the remaining events get `wtb_status` and no verdict.
- Answers are kept for one search only. A scheduled search looks its addresses up again on every
  run, so mind the allowance when you schedule one often.
- The field must hold a single address, without a port or a zone id (`fe80::1%eth0`).

## Troubleshooting

`wtb_status` tells why an event has no verdict, and the search shows a warning in the job
inspector when lookups stopped.

| `wtb_status` | Meaning |
|---|---|
| `ok` | Answered |
| `invalid_ip` | The field does not hold one IPv4 or IPv6 address. Not sent |
| `quota_exhausted` | Your allowance ran out partway through a batch. Not checked |
| `unavailable` | The API could not count the address at that moment. Not checked, try again shortly |
| `failed 401 unauthorized` | The stored key is wrong. Store it again |
| `failed 403 forbidden` | The account cannot use the API |
| `failed 429 quota_exhausted` | Your allowance is used up. The warning names the reset time |
| `failed 429 rate_limited`, `failed 503 unavailable` | Still busy after one retry. Run the search again |
| `failed network` | The search head could not reach `api.whatoblock.com` |
| `failed no_api_key` | The key could not be read: HTTP 404 means it is not stored, HTTP 403 that the role lacks `list_storage_passwords` |

`Unknown search command 'whatoblock'`: the app is not installed on this search head, or Splunk was
not restarted after installing it.

The command logs the number of addresses and requests of each chunk to the search's
`search.log` (Job, Inspect Job).

## Development

The tests need Python 3.13, like the command.

```sh
python3.13 -m venv .venv && . .venv/bin/activate
pip install -r tests/requirements.txt ruff splunk-appinspect
pytest tests
ruff check . && ruff format --check .
./build.sh && splunk-appinspect inspect dist/TA-whatoblock-1.0.0.tar.gz --mode precert
```

The tests run offline against answers the API gave on 17 December 2026, in `tests/fixtures/`,
and drive the command through Splunk's chunked protocol. `batch-refused-entries.json` is built
from a recorded answer and the documented shape of refused entries, because no recorded answer
with them exists yet.

splunk-appinspect 4.4.1 reports no failures. Its warnings concern the vendored SDK (its version,
and a `subprocess` call in a module the command does not use) and a general note on Python files.
