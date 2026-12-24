# whatoblock IP Intelligence for MISP

An expansion module for [misp-modules](https://github.com/MISP/misp-modules) that looks up IP addresses in the
[whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api) and tags them with the verdict.

It enriches `ip-src`, `ip-dst`, `ip-src|port` and `ip-dst|port` attributes. For each one it returns:

- one `whatoblock:verdict` tag for the latest answer and `whatoblock:reason` tags on the attribute,
- a `text` attribute such as `192.0.2.10 malicious: c2_server, malicious_behaviour, scanning`, with `valid_until` in
  its comment while it lies ahead (`whatoblock IP Intelligence, valid until 2027-01-05T02:00:00Z`),
- a `link` attribute to the evidence page of the address (IPv4 only, the API has no evidence page for IPv6 yet).

When you enrich an attribute again, the tags of the earlier verdict are taken off, so an address that went from
malicious to suspicious no longer carries both. If you turn on `taxonomy_tags`, it also adds tags of the standard
MISP taxonomies (`ioc`, `rsit`, `tor`, `false-positive`).

## Requirements

- MISP 2.5.53 or later, or MISP 3.0. Tested with MISP 3.0.0 with misp-modules 3.1.7, and MISP 3.0.1 with
  misp-modules 3.1.9. Do not enable the module on MISP before 2.5.53: those versions cannot read its `api_key`
  setting definition, so the module gets no key, and on PHP 8 the Enrich attribute and Enrich event jobs can fail
  for every enrichment module.
- misp-modules with Python 3.10 or later and `requests` (both ship with misp-modules).
- A whatoblock API key. Any key from your profile works.
- The `whatoblock` taxonomy from `taxonomy/whatoblock/machinetag.json` loaded and enabled (see below).
- With `taxonomy_tags` on, also the MISP taxonomies `rsit`, `ioc`, `false-positive` and `tor` enabled.

## Install

Copy `whatoblock.py` into the `expansion` folder of your custom modules root and restart misp-modules:

```sh
mkdir -p /opt/misp-custom-modules/expansion
cp whatoblock.py /opt/misp-custom-modules/expansion/
misp-modules -l 127.0.0.1 --custom /opt/misp-custom-modules
```

With systemd, add `--custom /opt/misp-custom-modules` to the `ExecStart` of the misp-modules unit and restart it.
With [misp-docker](https://github.com/MISP/misp-docker), copy the file to `./custom/expansion/` and restart the
`misp-modules` container.

Check that misp-modules loaded it:

```sh
curl -s http://127.0.0.1:6666/modules | jq '.[] | select(.name == "whatoblock")'
```

misp-docker does not publish port 6666 and its misp-modules image has no curl. Ask from the MISP container
instead: `docker compose exec misp-core curl -s http://misp-modules:6666/modules`.

### Load the whatoblock taxonomy

The taxonomy holds every tag the module writes in the `whatoblock` namespace. Once it is enabled with all its
tags, the tags exist in MISP and users with only the tagger permission can use them. Without it, a tag that does
not exist yet is only created for a user with the tag editor permission, and MISP skips it for everyone else
without a message.

Load it in one of two ways, as a site admin:

- Copy it into MISP's taxonomies folder, then under Event Actions, Taxonomies, click Update Taxonomies:

  ```sh
  mkdir -p /var/www/MISP/app/files/taxonomies/whatoblock
  cp taxonomy/whatoblock/machinetag.json /var/www/MISP/app/files/taxonomies/whatoblock/
  ```

  The folder belongs to the misp-taxonomies checkout, so copy the file again after updating that checkout.
- Or send it to the API:

  ```sh
  curl -X POST https://misp.example.org/taxonomies/import \
    -H "Authorization: YOUR_MISP_AUTH_KEY" -H "Accept: application/json" -H "Content-Type: application/json" \
    --data @taxonomy/whatoblock/machinetag.json
  ```

Then open the `whatoblock` taxonomy under Event Actions, Taxonomies, enable it and enable all its tags.

## Configure

1. In MISP, open Administration, Server Settings & Maintenance, Plugin settings, Enrichment.
2. Set `Plugin.Enrichment_services_enable` to `true`, then reload the page.
3. Set `Plugin.Enrichment_whatoblock_enabled` to `true` and `Plugin.Enrichment_whatoblock_api_key` to your API key.
   Give MISP its own named key in your profile, so you can delete it alone.
4. Optional: set `Plugin.Enrichment_whatoblock_taxonomy_tags` to `true` to also add `ioc`, `rsit`, `tor` and
   `false-positive` tags (default `false`). Enable those taxonomies with all their tags first. Read Enriching again
   before you turn it on: enriching again can then take off such tags that an analyst added.

The users who run the enrichment need the tagger permission, because taking tags off needs it.

Once saved, MISP shows the API key as `*****` and its settings API refuses to read it back. To change the key,
enter the new one.

### Upgrade

Copy the new `whatoblock.py` over the old one and restart misp-modules. The settings keep their names, so the
saved API key and options stay as they are.

### Uninstall

1. While the module is still installed, set `Plugin.Enrichment_whatoblock_enabled` to `false` and overwrite
   `Plugin.Enrichment_whatoblock_api_key` with a placeholder such as `none` (MISP refuses an empty value). MISP
   keeps a module's settings in `app/Config/config.php` after the module is gone, and its settings page no
   longer shows them.
2. Delete `whatoblock.py` from the custom modules folder and restart misp-modules.
3. Delete the key MISP used in your whatoblock profile.
4. The tags and the text and link attributes the module added stay on your events.

## What each verdict becomes

| Verdict | Tags on the attribute | With `taxonomy_tags` also |
| --- | --- | --- |
| `malicious` | `whatoblock:verdict="malicious"` and reason tags | `ioc:artifact-state="malicious"` and the tags of the table below |
| `suspicious` | `whatoblock:verdict="suspicious"` and reason tags | the tags of the table below |
| `known_service` | `whatoblock:verdict="known_service"` and a reason tag for what makes it a known service (`known_scanner`, `ai_crawler`, `web_crawler`, `shared_front_end`, `allowlisted`) | `false-positive:risk="high"` |
| `not_seen` | `whatoblock:verdict="not_seen"`, and `whatoblock:reason="not_globally_routable"` for a private or reserved address. No text or link attribute | nothing |

Every enriched attribute carries exactly one `whatoblock:verdict` tag, the one of its latest answer. `not_seen`
gets one too, so you can tell an address that was looked up and not seen from one that was never looked up.

Reason tags are `whatoblock:reason="<code>"` with the reason codes of the API, such as `c2_server` or
`malicious_earlier`. A reason code the module does not know yet is left out of the tags and shown in the text.
The reasons a malicious address had before it turned suspicious (`earlier_reasons`) are in the text only.

Taxonomy tags from the reasons, for malicious and suspicious answers, when `taxonomy_tags` is on:

| Reason | Tag |
| --- | --- |
| `c2_server` | `rsit:malicious-code="c2-server"` |
| `c2_download` | `rsit:malicious-code="infected-system"` |
| `malicious_behaviour`, `exploit_attempt` | `rsit:intrusion-attempts="exploit"` |
| `ddos_l7` | `rsit:availability="ddos"` |
| `scanning`, `scanning_broad` | `rsit:information-gathering="scanner"` |
| `tor_exit` | `tor:tor-relay-type="exit-relay"` |
| a `login_bruteforce`, `login_slow_bruteforce` or `user_enumeration` tag in the answer | `rsit:intrusion-attempts="brute-force"` |

The score is not used. Act on the verdict, as the API documentation asks.

## Enriching again

The row for the enriched attribute lists every `whatoblock` tag that the new answer does not give under
`remove_tags`. MISP takes those off the attribute and adds the current ones. In the Enrichment Results screen they
show up in a Tags to remove field that you can edit before you submit. The Enrich event and Enrich attribute
background jobs apply them directly.

By default the module takes off only `whatoblock` tags, never a tag of another taxonomy. With `taxonomy_tags` on it
also lists the 9 `ioc`, `rsit`, `tor` and `false-positive` tags of the tables above under `remove_tags` when the new
answer does not give them. MISP cannot tell who added a tag, so such a tag comes off also when an analyst added it
by hand, on every attribute of the event with the same type and value. MISP logs each removal. Other tags of
those taxonomies, such as `rsit:fraud="phishing"`, are never taken off. Keep `taxonomy_tags` off if analysts set
these 9 tags themselves.

MISP ignores `remove_tags` for a user without the tagger permission. It then handles the row for the enriched
attribute as a new attribute: it is refused as a duplicate, or added as a second attribute without tags when the
enriched one has a category other than Network activity. Either way the verdict tags do not reach the enriched
attribute. The text and link attributes still arrive. Give the user the tagger permission to get the tags.

To keep verdicts current, enrich again on a schedule, for example with `/events/enrichEvent` from a cron job or a
MISP workflow. The text attribute holds only the verdict and the reasons. A new one is added when they change, and
MISP never takes back the text attributes of earlier runs, so the older ones stay as a history next to the current
tags. When only `valid_until` changed, MISP skips the text as a duplicate and the existing one keeps the
`valid_until` of the run that added it in its comment. The tags always follow the latest answer.

## Setting to_ids

MISP keeps only the tags an enrichment returns for the enriched attribute. A `to_ids` value sent by a module is
dropped, so no enrichment module can set it. Set it in a second step. This [PyMISP](https://github.com/MISP/PyMISP)
script sets `to_ids` on attributes whose latest verdict is malicious and clears it on attributes with any other
whatoblock verdict. Run it after each enrichment run:

```python
from pymisp import PyMISP

misp = PyMISP("https://misp.example.org", "YOUR_MISP_AUTH_KEY")

for tags, to_ids in (
    (['whatoblock:verdict="malicious"'], True),
    (
        [
            'whatoblock:verdict="suspicious"',
            'whatoblock:verdict="known_service"',
            'whatoblock:verdict="not_seen"',
        ],
        False,
    ),
):
    for attribute in misp.search(controller="attributes", tags=tags, to_ids=not to_ids, pythonify=True):
        attribute.to_ids = to_ids
        misp.update_attribute(attribute)
```

Attributes without a `whatoblock:verdict` tag were never enriched by the module, and the script leaves them as
they are.

## Limits and caveats

- Allowance: MISP looks up one address per request and every address counts as one lookup, also when it is
  `not_seen`. Enriching a whole event with 100 addresses can use a day of the included allowance (25 to 100 lookups
  a day). Use an API plan for regular enrichment, and leave the module out of automatic enrichment unless the plan
  covers it.
- Hourly limit: your plan also limits the addresses per hour, see the
  [API documentation](https://whatoblock.com/documentation/ip-lookup-api). When a large event passes it, lookups
  fail with `429 rate_limited` until the hour has room again. Enrich the rest of the event later.
- Failed lookups: a refused or failed lookup (wrong key, used up allowance, rate limit, service unavailable) returns
  an error and changes nothing on the attribute. MISP shows the error when you enrich by hand. The background jobs
  skip a module error without a message, so part of an event can stay unenriched when the allowance runs out or
  the hourly limit is reached.
- Retries: a `rate_limited` or `unavailable` answer, or a dropped connection, is tried once more, after
  `Retry-After` for an answer, only when that fits in the time MISP gives the module
  (`Plugin.Enrichment_whatoblock_execution_timeout` when set, otherwise `Plugin.Enrichment_timeout`, 10 seconds by
  default). Both tries carry the same `Idempotency-Key`, so the API counts the lookup once. `quota_exhausted` is
  never waited out, a server error without `Retry-After` (502, 504, a CDN error page) is not tried again, and
  neither is a lookup that ran out of time.
- Timeout: the module answers within the time MISP gives it, less one second, whatever the network does (slow
  name lookup, slow connect, an answer that arrives slowly), so MISP shows `whatoblock API did not answer in time`
  instead of a bare `Timeout.`.
- Redirects are not followed, so the API key is only ever sent to `api.whatoblock.com`. An answer larger than
  1 MiB is refused.
- Refused key: after `401 unauthorized` the module sends no request with that key for 5 minutes, and after
  `429 quota_exhausted`, or a `429 rate_limited` that asks to wait more than 60 seconds, for as long as the API
  asks, at most 15 minutes. It answers with the earlier error instead. Repeated refused keys can block the client
  address for a while, and the Enrich event job asks once per attribute.
  A new key is used at once. misp-modules keeps this in memory only, a restart clears it.
- The API answers within 18 seconds even when it is busy. If `did not answer in time` shows up often, raise
  `Plugin.Enrichment_whatoblock_execution_timeout` to 20.
- Expiry: MISP decay models do not read `valid_until`. They count from the attribute's `last_seen`, or from its
  last change, and an enrichment cannot set `last_seen`. Keep `valid_until` from the text attribute's comment in
  mind, and enrich again: once the evidence is older than `valid_until` the API answers with a lower verdict and
  the tags follow.
- An answer's `valid_until` can lie in the past already: the API serves an answer until its next data update.
  The text attribute's comment then names no `valid_until`. Once the `valid_until` in the comment has passed, the
  tags are out of date until the next enrichment.
- Hover: the module is not offered as a hover module, because every hover would count as a lookup.

## Troubleshooting

- The module is missing from Plugin settings: check that `curl http://127.0.0.1:6666/modules` lists `whatoblock`,
  run that check from the MISP host or container, and reload the settings page after enabling the service.
- `whatoblock API 401 unauthorized`: the API key is wrong or was deleted. Copy it again from your profile.
- `whatoblock API 429 quota_exhausted`: the allowance is used up. The message says when it resets.
- `whatoblock API 429 rate_limited` for many addresses in a row: the hourly limit is reached, see above.
- The text and link attributes arrive but the address has no new tags: check the MISP version (2.5.53 or later),
  that the user has the tagger permission, and that the `whatoblock` taxonomy (and with `taxonomy_tags` the other
  four) is enabled with all its tags.
- `Plugin.Enrichment_whatoblock_taxonomy_tags must be true or false`: set the option to `true` or `false`, or
  leave it empty.
- `The whatoblock API key is missing` although it is set: the MISP version is older than 2.5.53. Disable the
  module and upgrade MISP.
- `The whatoblock API key holds characters no key has`: the saved key has a character such as a typographic quote
  or a line break from copying. Paste the key again.
- A second attribute with the same address appears: the user who ran the enrichment lacks the tagger permission,
  see Enriching again.

## Tests

```sh
python -m venv .venv && . .venv/bin/activate
pip install requests pytest ruff
pytest
ruff check . && ruff format --check .
```

The tests run offline against answers recorded from the API in December 2026. The addresses of malicious and
suspicious hosts in them are replaced with documentation addresses.
