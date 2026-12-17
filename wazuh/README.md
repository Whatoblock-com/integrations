# whatoblock IP Intelligence for Wazuh

Checks the source addresses of Wazuh alerts against the
[whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api) and raises or lowers
alert levels by verdict. There are two ways to do it. Use one of them, not both.

- **Custom integration, per alert.** integratord runs `custom-whatoblock` for each alert of the groups you
  choose. It looks up the alert's source address and sends the result back to analysisd as a new event,
  which the rules turn into an alert by verdict. Answers arrive within seconds, and each address costs one
  lookup an hour at most.
- **CDB list, in batches.** `whatoblock-cdb` runs from cron, looks up the source addresses of new alerts in
  batches and writes the CDB list `etc/lists/whatoblock`. Rules match alerts against the list as they are
  analysed and change the level of the original alert. No API call per alert, but a new address is listed
  only after the next run.

## Requirements

- A Wazuh manager 4.14. Tested with Wazuh 4.14.11 (wazuh-docker, single node) in December 2026.
- Wazuh 4.x only. Wazuh 5.0 removed integratord, the rules XML and CDB lists, and the manager refuses to start with
  an `<integration>` block (see the
  [Wazuh 5.0.0 release notes](https://github.com/wazuh/wazuh/releases/tag/v5.0.0)). For Wazuh 5 use
  [wazuh5](../wazuh5).
- Nothing to install: both scripts use the Python and the `requests` package that ship with the manager in
  `/var/ossec/framework/python`.
- For `whatoblock-cdb --reload`: Wazuh 4.13 or later and a Wazuh server API user allowed
  `manager:read` and `manager:restart`. With `manager:restart` alone the reload is refused with 403.
- A whatoblock API key. Every address looked up counts as one lookup, also when it is not_seen. Choose the
  alerts you enrich with care, and see the API plans on the documentation page for more than a lab.

Put the API key in a file only root and the wazuh group can read:

```sh
install -m 640 -o root -g wazuh /dev/null /var/ossec/etc/whatoblock.key
vi /var/ossec/etc/whatoblock.key
```

## Custom integration

Install the scripts and the rules on the manager, on every node of a cluster:

```sh
install -m 750 -o root -g wazuh integrations/custom-whatoblock integrations/custom-whatoblock.py /var/ossec/integrations/
install -m 660 -o wazuh -g wazuh rules/whatoblock_rules.xml /var/ossec/etc/rules/
```

Add the `<integration>` block of `ossec-integration.xml` to `/var/ossec/etc/ossec.conf`, then restart the
manager with `systemctl restart wazuh-manager`.

```xml
<integration>
  <name>custom-whatoblock</name>
  <api_key>file:/var/ossec/etc/whatoblock.key</api_key>
  <group>authentication_failed,authentication_success,attack,web</group>
  <alert_format>json</alert_format>
</integration>
```

- `<api_key>` takes the key itself or `file:` and a path. integratord puts the value on the command line of
  the script, where every local user can read it, so use the file.
- `<group>`, `<level>` and `<rule_id>` choose the alerts that are looked up. Keep them narrow: an alert
  group that fires for every web request uses your allowance fast.
- `<options>` takes JSON. `fields` lists where the address is, first match wins. The default is
  `["data.srcip"]`, the field the syslog decoders fill. Suricata alerts carry `data.src_ip`:
  `<options>{"fields": ["data.srcip", "data.src_ip"]}</options>`.
- `<hook_url>` is not needed. When set, it replaces the API address `https://api.whatoblock.com`.

### What each verdict becomes

| Rule | Level | When |
|---|---|---|
| 100901 | 12 | malicious |
| 100902 | 6 | suspicious, while its `valid_until` lies ahead |
| 100903 | 3 | suspicious after its `valid_until` has passed, which only an answer from the cache can be |
| 100904 | 2 | known_service, likely noise |
| 100905 | 2 | not_seen, which is no proof that the address is clean |
| 100906 | 3 | the lookup failed, the address was not checked |

Levels below 3, the default `log_alert_level`, are not stored as alerts. The original alert stays as it
was. The new alert carries the result under `data.whatoblock`: `lookup` (ok or failed), `ip`, `verdict`,
`score`, `reasons`, `earlier_reasons`, `valid_until`, `expired`, `first_seen`, `last_seen`, `shared_exit`,
`country`, `asn`, `as_name`, `usage`, `tags`, `evidence_url`, `cached`, `error` for a failure, and
`source` with the id, rule and description of the alert that was looked up.

Private and reserved addresses are not looked up. Alerts without an address in the chosen fields are
skipped.

## CDB list

Install the builder and the rules:

```sh
install -m 750 -o root -g root cdb/whatoblock-cdb.py /usr/local/sbin/whatoblock-cdb
install -m 660 -o wazuh -g wazuh rules/whatoblock_rules.xml /var/ossec/etc/rules/
```

Declare the list in the `<ruleset>` block of `/var/ossec/etc/ossec.conf`:

```xml
<list>etc/lists/whatoblock</list>
```

Run the builder once, which creates the list, then restart the manager so analysisd loads the new list:

```sh
/usr/local/sbin/whatoblock-cdb
systemctl restart wazuh-manager
```

Then run it every hour with `--reload`, for example from `/etc/cron.d/whatoblock-cdb`, mode 600 because it
holds the Wazuh API password:

```
WAZUH_API_USER=whatoblock-cdb
WAZUH_API_PASSWORD=api-user-password
20 * * * * root /usr/local/sbin/whatoblock-cdb --reload
```

Each run reads the alerts written to `/var/ossec/logs/alerts/alerts.json` since the last run, looks up the
public addresses in `data.srcip` that were not looked up in the last hour, in batches of 50, and rewrites
the list when it changed. With `--reload` it then asks analysisd to reload the ruleset through the Wazuh
server API (`PUT /manager/analysisd/reload`). Answers are kept in `/var/ossec/var/whatoblock-cdb.json`.

| Option | Default | Meaning |
|---|---|---|
| `--field FIELD` | `data.srcip` | Address field of the alerts, repeat for more |
| `--file PATH` | | Also look up the addresses in this file, one per line |
| `--batch-size N` | `50` | Addresses per request, up to your plan's addresses per request |
| `--reload` | off | Reload the ruleset when the list changed. Needs `WAZUH_API_USER` and `WAZUH_API_PASSWORD`. `WAZUH_API_URL` defaults to `https://localhost:55000`, `WAZUH_API_CA` names the authority of the API certificate when it is not the self signed one |
| `--alerts`, `--list`, `--state`, `--api-key-file` | Wazuh paths | Where the files are |

### What each verdict becomes

The list holds one line per address, `address:verdict`. IPv6 keys are quoted.

| Verdict | In the list | Rule |
|---|---|---|
| malicious | Until its `valid_until` | 100910, level 12 |
| suspicious | While its `valid_until` lies ahead | 100911, level 7 |
| known_service | For a day after the lookup | 100912, level 2, which quiets failed logins, web and attack alerts. Never applied to a successful login |
| not_seen | Not listed | none |
| not checked | The earlier line stays, the next run tries again | none |

The rules apply to alerts of the groups `authentication_failed`, `authentication_success`, `web` and
`attack`, and read the decoded field `srcip`. Change `<if_group>` and the `field` of `<list>` for other
decoders.

## Limits and caveats

- Use `lookup="match_key_value"` in list rules. In Wazuh 4.14.11 `address_match_key_value` matched
  addresses that were not in the list and returned the wrong value.
- analysisd loads CDB lists when it starts or reloads the ruleset. Without `--reload` or a restart it keeps
  matching the list it loaded, also after an address was removed.
- In a cluster, run `whatoblock-cdb` on the master. The cluster copies the list to the workers, but
  `--reload` reloads the master only: reload the workers with `PUT /cluster/analysisd/reload` or restart
  them.
- A list rule takes the place of the rule it matched, so the alert keeps the level and groups of the list
  rule only.
- integratord runs one integration at a time and waits for it. A `Retry-After` of up to 60 seconds after
  a rate limit delays the alerts behind it.
- When the allowance is used up, the integration stops calling the API until it resets and sends a
  "not checked" event (rule 100906) for each alert meanwhile.
- Integrations run as the wazuh user, which cannot write to `/var/ossec/var`. The answer cache is
  `/var/ossec/tmp/whatoblock-cache.db`, which the manager empties when it restarts.
- Numbers in the event, such as the score, are strings in the alert.
- The address is used as the alert wrote it. A list key matches only the same spelling, which is the one
  the builder read from the alerts.

## Troubleshooting

- Errors of the integration go to `/var/ossec/logs/integrations.log`. For more, set
  `integrator.debug=2` in `/var/ossec/etc/local_internal_options.conf` and restart the manager. The
  script then logs each event it sends.
- `Couldn't execute command` in `ossec.log`: both files in `/var/ossec/integrations` need owner
  `root:wazuh` and mode 750.
- To see which rule an event matches, paste its JSON part from the debug log into
  `/var/ossec/bin/wazuh-logtest`.
- `whatoblock-cdb` prints a JSON summary. Exit status 2 means some addresses were not checked (the
  summary lists the reasons), 1 that the ruleset reload failed. A failed reload is tried again on the
  next run.
- `413 batch_too_large`: `--batch-size` is above your plan's addresses per request.

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements-test.txt
.venv/bin/pytest
.venv/bin/ruff check . && .venv/bin/ruff format --check .
xmllint --noout rules/whatoblock_rules.xml ossec-integration.xml
```

The tests run the scripts against sample alerts and answers recorded from the API on 17 December 2026,
offline, with a real Unix socket in place of analysisd.
The entries refused partway in `batch-quota-partway.json` follow the documented shape, as no
recording of one exists.
