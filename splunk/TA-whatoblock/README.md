# whatoblock IP Intelligence App (TA-whatoblock)

Version 1.1.0. Adds the whatoblock IP Intelligence verdict of an IPv4 or IPv6 address to Splunk
events with one search command:

```
index=fw | stats count by src_ip | whatoblock field=src_ip
```

The verdict says whether whatoblock sensors recorded the address attacking, scanning or serving
malware (`malicious`, `suspicious`), whether it belongs to a verified crawler, scanner or known
service (`known_service`), or whether nothing was recorded (`not_seen`). API documentation:
https://whatoblock.com/documentation/ip-lookup-api

## Requirements

- Splunk Enterprise 10.2, 10.4 or 10.6, on the search head. The commands run on Python 3.13,
  which Splunk offers from 10.2 on. Tested with Splunk Enterprise 10.2.11, 10.4.6 and
  10.6.2.5. Splunk Cloud Platform is not tested by us.
- Outbound HTTPS from the search head to `api.whatoblock.com` on port 443.
- A whatoblock account and an API key from your whatoblock profile. Free accounts have 25
  lookups a day. Every public address looked up counts against your allowance, also when the
  answer is `not_seen`.

## External calls

The app connects to one host only: `https://api.whatoblock.com`, with TLS certificate
verification on. It never follows a redirect and never uses plain HTTP.

| When | Request | What is sent |
|---|---|---|
| `whatoblock` in a search | `POST /v1/ip` | The distinct public addresses of the field, up to 50 per request |
| `whatoblockcheck`, and Save on the setup page | `HEAD /v1/ip/<address>` for the first address of the documentation network 192.0.2.0/24 | Nothing but the key. Not counted against the allowance |

Every request carries the API key in the `X-API-Key` header and the user agent
`whatoblock-splunk/<version>`. Nothing else leaves Splunk: no event data, no user names, no search
text. Addresses that are not globally routable are answered by the app itself and never sent,
with the same rules the API applies: private, loopback, link local, shared (100.64.0.0/10),
benchmarking, multicast, reserved and documentation addresses, every IPv6 address outside global
unicast 2000::/3 (NAT64 64:ff9b::/96 aside), and an IPv4 address inside a 6to4, NAT64 or Teredo
address when that IPv4 address is one of these. The whatoblock privacy policy:
https://whatoblock.com/privacy

## Install

1. In Splunk Web, go to Apps, Manage Apps, Install app from file, and upload the package. Or
   extract it into `$SPLUNK_HOME/etc/apps/` and restart Splunk.
2. In a search head cluster, deploy it from the deployer. Indexers and forwarders do not need it:
   the commands run on the search head only.
3. Store the API key as described below.

## Store the API key

The key goes into the Splunk credential store (`storage/passwords`), which keeps it encrypted,
under realm `whatoblock` and user name `api_key` in this app. It is never written to a `.conf`
file.

### On the setup page

Go to Apps, Manage Apps, and click Set up in the row of whatoblock IP Intelligence App.
Paste the key and click Save and test (Show reveals what you typed). The page stores the key, then
tests it with a request that is never counted and shows the lookups left today, or the exact error
and what to do about it. Test the stored key runs the same test without saving. Saving a key needs
the `admin` or `sc_admin` role. To replace the key later, open the page again (Setup in the app's
menu) and save the new one. Below the key, the page shows two example searches to copy or open in
Search.

### Through the REST API (Splunk Enterprise)

```sh
read -rs WHATOBLOCK_API_KEY    # paste the key, then press Enter
printf %s "$WHATOBLOCK_API_KEY" | curl -s -u admin \
    https://localhost:8089/servicesNS/nobody/TA-whatoblock/storage/passwords \
    -d name=api_key -d realm=whatoblock --data-urlencode password@-
unset WHATOBLOCK_API_KEY
```

curl asks for the admin password. Reading the key from standard input keeps it out of the shell
history and the process list. If the management port uses the default self signed certificate,
add `--cacert $SPLUNK_HOME/etc/auth/cacert.pem` or point curl at your own CA.

To replace the key later, send it to the credential itself:

```sh
printf %s "$WHATOBLOCK_API_KEY" | curl -s -u admin \
    https://localhost:8089/servicesNS/nobody/TA-whatoblock/storage/passwords/whatoblock%3Aapi_key%3A \
    --data-urlencode password@-
```

### Test the key

```
| whatoblockcheck
```

`wtb_status` is `ok` when the key works, and `wtb_allowance_left` shows the lookups left today.

### Who can run the commands

The commands read the key with the session of the user who runs the search. Splunk lets a role
read stored credentials only with the `list_storage_passwords` capability, which `admin` has and
`user` and `power` do not. Give it to the roles that should run `whatoblock` (Settings, Roles).
That capability lets a role read every stored credential in the apps it can read, so give it to
as few roles as you can, for example one role for the people and scheduled searches that enrich.

## Fields

| Field | Value |
|---|---|
| `wtb_verdict` | `malicious`, `suspicious`, `known_service` or `not_seen`. Empty when the address was not checked |
| `wtb_score` | 0 to 100, ranks addresses within one verdict |
| `wtb_reasons` | Why, as codes such as `c2_server` or `scanning_broad` (multivalue). New codes can appear |
| `wtb_earlier_reasons` | Reasons that no longer make the address malicious, because the evidence is old or it is a Tor exit or shared egress (multivalue) |
| `wtb_last_seen` | Start of the last hour the address was seen |
| `wtb_valid_until` | When the verdict stops holding if nothing new is seen. Empty for `known_service` and `not_seen` |
| `wtb_expired` | `true` when `wtb_valid_until` has passed at search time, `false` when it lies ahead, empty without one |
| `wtb_shared_exit` | `true` when the address worked as a Tor exit or a proxy, so many people may share it |
| `wtb_country` | Country code |
| `wtb_asn` | AS number |
| `wtb_evidence_url` | The address on whatoblock IP Intelligence. Empty for IPv6 and private addresses |
| `wtb_status` | `ok` when the address has a verdict, otherwise why not (see Troubleshooting) |

Events whose field is empty get no `wtb_` fields. A private or reserved address gets
`wtb_verdict=not_seen` with the reason `not_globally_routable`, as the API would answer.

## Using the verdict

| Verdict | Suggested use |
|---|---|
| `malicious` | Alert or block while `wtb_expired` is `false` |
| `suspicious` | Review or lower priority alerts, while `wtb_expired` is `false`. After that it is context only |
| `known_service` | A verified crawler or scanner, a CDN or an allowlisted service: suppress or close the alert |
| `not_seen` | Nothing recorded, which is no proof that the address is clean. Keep your own priority |

Act on the verdict, not on the score alone. An answer can already be past its
`wtb_valid_until` when it arrives, because the API serves each snapshot until the next one is
built: `wtb_expired` tells you. Results you keep, for example in a summary index, are out of date
once `wtb_valid_until` has passed.

An alert search:

```
index=fw action=allowed
| stats count, latest(_time) as last_event by src_ip
| whatoblock field=src_ip
| where wtb_verdict IN ("malicious", "suspicious") AND wtb_expired="false"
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
  plan that allows more, set it: `whatoblock field=src_ip batch_size=500` (at most 1000). When a
  batch is larger than your plan allows, the command splits it.
- Within one search, requests are sent one at a time, at most one a second. Searches that run at
  the same time, such as several dashboard panels with `whatoblock`, are not paced against each
  other and can meet the API rate limit together.
- A `429 rate_limited` or a `503 unavailable` is retried once after the `Retry-After` the API
  sends, when that is 60 seconds or less. A server error without `Retry-After` is not retried. A
  dropped connection or an answer cut off on the way is retried once with the same
  `Idempotency-Key`, so it is not counted twice.
- Your plan also limits the addresses per hour, see the
  [API documentation](https://whatoblock.com/documentation/ip-lookup-api). A batch that does not fit
  in what is left of the hour is refused as a whole with `429 rate_limited`. Run the search again
  later, or over fewer addresses.
- `429 quota_exhausted` is never waited out. After any failed request the command stops looking
  up for the rest of the search, and the remaining events get `wtb_status` and no verdict.
- After `401 unauthorized` no search sends a request with that key for 5 minutes, and after
  `429 quota_exhausted` until the reset the API names, at most 15 minutes. Repeated refused keys can block the
  client address for a while. A new key is used at once. The app keeps this in
  `var/holds.json` in its own folder, with a digest of the key, never the key.
- Answers are kept for one search only. A scheduled search looks its addresses up again on every
  run, so mind the allowance when you schedule one often.
- The field must hold a single address, without a port or a zone id (`fe80::1%eth0`). A
  multivalue field is not looked up. Other spellings of one address, such as upper case IPv6 or an
  IPv4 mapped IPv6 address, are looked up once. A NAT64, 6to4 or Teredo address is looked up as
  the IPv4 address inside it, as the API does.

## Troubleshooting

`wtb_status` tells why an event has no verdict, and the search shows a warning in the job
inspector when lookups stopped.

| `wtb_status` | Meaning |
|---|---|
| `ok` | Answered |
| `invalid_ip` | The field does not hold one IPv4 or IPv6 address. Not sent |
| `quota_exhausted` | Your allowance ran out partway through a batch. Not checked |
| `unavailable` | The API could not count the address at that moment. Not checked, try again shortly |
| `bad_response` | The API answer for the address was not in the documented form. Not checked |
| `not_answered` | The API answer did not name the address. Not checked |
| `failed 401 unauthorized` | The stored key is wrong. Store it again |
| `failed 403 forbidden`, `failed 403 access_denied` | The account cannot use the API, or the search head address is blocked |
| `failed 429 quota_exhausted` | Your allowance is used up. The warning names the reset time |
| `failed 429 rate_limited`, `failed 503 unavailable` | Still busy after one retry, or the hourly limit of your plan is reached. Run the search again later |
| `failed 502 ...`, `failed 504 ...` | The API was not reachable behind its proxy. Run the search again later |
| `failed 200 bad_response` | The answer was cut off, too large or not JSON |
| `failed 3xx redirect` | Something on the way redirected the request. Not followed |
| `failed network` | The search head could not reach `api.whatoblock.com`, or got no answer in time |
| `failed tls` | The certificate of `api.whatoblock.com` could not be verified, for example behind a TLS inspecting proxy |
| `failed no_api_key` | The key could not be read: HTTP 404 means it is not stored, HTTP 403 that the role lacks `list_storage_passwords` |

`Unknown search command 'whatoblock'`: the app is not installed on this search head, or Splunk
was not restarted after installing it.

With `logging_level=INFO` the command logs the number of addresses and requests of each chunk to
the search's `search.log` (Job, Inspect Job), for example
`... | whatoblock field=src_ip logging_level=INFO`. It never logs the key.

## Upgrade from 1.0.0

Install the new package over the old one (Install app from file, Upgrade app). The stored key
stays. Version 1.1.0 adds the setup page and `whatoblockcheck`, answers private addresses itself,
holds refused keys across searches and checks every answer field.

An upgrade lays the new files over the old folder, so files of the old version that the new one no
longer has stay there, unused. For a clean folder, remove the app before you install the new
version (`splunk remove app TA-whatoblock`, or delete `$SPLUNK_HOME/etc/apps/TA-whatoblock` and
restart Splunk), then store the key again: removing the app removes the stored key too.

## Uninstall

Remove the stored key first, then the app:

```sh
curl -s -u admin -X DELETE \
    https://localhost:8089/servicesNS/nobody/TA-whatoblock/storage/passwords/whatoblock%3Aapi_key%3A
```

Then delete `$SPLUNK_HOME/etc/apps/TA-whatoblock` and restart Splunk. On Splunk Cloud Platform,
uninstall the app from Apps, Manage Apps.

## Support

Developer supported by whatoblock. Email ops@whatoblock.com, or open an issue at
https://github.com/Whatoblock-com/integrations

## Licence

Apache License 2.0, https://www.apache.org/licenses/LICENSE-2.0 (see `LICENSE` and `NOTICE`).
The bundled Splunk Enterprise SDK for Python 3.0.2 (`bin/lib/splunklib`, the modules the
commands use) is also under the Apache License 2.0, see `bin/lib/splunk_sdk-3.0.2.dist-info/licenses/LICENSE`.
