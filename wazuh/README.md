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

- A Wazuh manager 4.14. Tested with Wazuh 4.14.12 and 4.14.11 (wazuh-docker, single node) in December 2026.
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
manager with `systemctl restart wazuh-manager`. With wazuh-docker, see [wazuh-docker](#wazuh-docker).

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
- `<hook_url>` is not needed. When set, it replaces the API address `https://api.whatoblock.com` and must start with
  `https://` (plain http only for a local stand in on localhost).

### What each verdict becomes

| Rule | Level | When |
|---|---|---|
| 101300 | 0 | every lookup result, parent of the rules below |
| 101301 | 12 | malicious, while its `valid_until` lies ahead |
| 101302 | 6 | suspicious, while its `valid_until` lies ahead |
| 101303 | 3 | malicious or suspicious after its `valid_until` has passed. Answers come from the latest snapshot of the API, so a fresh answer can be past it too. The CDB list drops such an address in the same way |
| 101304 | 2 | known_service, likely noise |
| 101305 | 2 | not_seen, which is no proof that the address is clean |
| 101306 | 3 | the lookup failed, the address was not checked |

Levels below 3, the default `log_alert_level`, are not stored as alerts. The original alert stays as it
was. The new alert carries the result under `data.whatoblock`: `lookup` (ok or failed), `ip`, `verdict`,
`score`, `reasons`, `earlier_reasons`, `valid_until`, `expired`, `first_seen`, `last_seen`, `shared_exit`,
`country`, `asn`, `as_name`, `usage`, `tags`, `evidence_url`, `cached`, `error` for a failure, and
`source` with the id, rule and description of the alert that was looked up.

Addresses that are not globally routable are not looked up. The integration judges them by the same
table as the API: private, shared, loopback, link local, multicast, reserved, benchmarking and
documentation ranges, and IPv6 outside `2000::/3`. An IPv4 address written as IPv6
(`::ffff:192.0.2.1`) is looked up as IPv4, and so is the IPv4 address inside a NAT64 (`64:ff9b::/96`),
6to4 (`2002::/16`) or Teredo (`2001::/32`) address. An address with a zone (`fe80::1%eth0`) is skipped,
as the API refuses it. Alerts without an address in the chosen fields are skipped.

### When a lookup fails

The alert of rule 101306 names the reason in `data.whatoblock.error`:

| Error | Cause | Lookups paused for |
|---|---|---|
| `unauthorized`, `forbidden` and any other 403 | The key is wrong, the account cannot use the API, or the API refuses this client | 60 seconds |
| `quota_exhausted` | The allowance is used up | until it resets (the `Retry-After` of the answer) |
| `rate_limited` | Too many requests, and the `Retry-After` is longer than 3 seconds | 10 seconds, or the `Retry-After` |
| `unavailable`, `http_5xx` and any other 5xx | The API is briefly unavailable | 30 seconds, or the `Retry-After` |
| `http_3xx` | The API answered with a redirect, which is never followed, so the key goes to the API host only | 30 seconds |
| `timeout`, `connection_failed` | No answer in time, or no connection | 30 seconds |
| `bad_response` | The answer is not the JSON the API sends, or longer than 1 MiB | 30 seconds |
| `no_api_key` | The key file is missing, empty or not readable by the wazuh group | not paused |
| `insecure_url` | `<hook_url>` is not an https address, so nothing is sent | not paused |
| `invalid_ip` and other refusals | The API refused this address only | not paused |

integratord runs one integration at a time and waits for it, so a slow lookup holds back every alert
behind it. Each run ends within 20 seconds, the answer read included: a lookup still running then is
stopped and sent as `timeout`. Within that time the request timeout is the `<timeout>` of the
integration (10 seconds by default), a connection
that could not be made is tried once more, a late or broken answer is not asked for again (the API
counts it all the same), and a `Retry-After` of up
to 3 seconds is waited for once. During a pause, alerts are sent as not checked at once, without a
call to the API, so an outage or a used up allowance does not hold back the queue.

## CDB list

Install the builder and the rules:

```sh
install -m 750 -o root -g root cdb/whatoblock-cdb.py /usr/local/sbin/whatoblock-cdb
install -m 660 -o wazuh -g wazuh rules/whatoblock_cdb_rules.xml /var/ossec/etc/rules/
```

`whatoblock_cdb_rules.xml` needs the list: without it analysisd ignores its rules and logs warning 7616
for each of them at every start. Declare the list in the `<ruleset>` block of
`/var/ossec/etc/ossec.conf`:

```xml
<list>etc/lists/whatoblock</list>
```

Run the builder once, which creates the list, then restart the manager so analysisd loads the new list:

```sh
/usr/local/sbin/whatoblock-cdb
systemctl restart wazuh-manager
```

Then run it every hour with `--reload`, for example from `/etc/cron.d/whatoblock-cdb`, mode 600 because it
holds the Wazuh API password. The Wazuh API user needs a role with `manager:read` and `manager:restart`
on `*:*:*`.

```text
WAZUH_API_USER=whatoblock-cdb
WAZUH_API_PASSWORD=api-user-password
20 * * * * root /usr/local/sbin/whatoblock-cdb --reload
```

Each run reads the alerts written to `/var/ossec/logs/alerts/alerts.json` since the last run, looks up the
public addresses in `data.srcip` that were not looked up in the last hour, in batches of 50 sent at least
1,1 seconds apart, and rewrites the list when it changed. Redirects are never followed. After midnight it reads the rest of the
previous day from `logs/alerts/<year>/<month>/ossec-alerts-<day>.json` or its `.gz`, so no alert is
missed when the manager starts a new file. The first run reads the whole of today's file. With `--reload` it then asks analysisd to reload the ruleset through the Wazuh
server API (`PUT /manager/analysisd/reload`). Answers are kept in `/var/ossec/var/whatoblock-cdb.json`.

| Option | Default | Meaning |
|---|---|---|
| `--field FIELD` | `data.srcip` | Address field of the alerts, repeat for more |
| `--file PATH` | | Also look up the addresses in this file, one per line |
| `--batch-size N` | `50` | Addresses per request, up to your plan's addresses per request |
| `--api-url URL` | `https://api.whatoblock.com` | The API address, https only (plain http only for a local stand in on localhost) |
| `--reload` | off | Reload the ruleset when the list changed. Needs `WAZUH_API_USER` and `WAZUH_API_PASSWORD`. `WAZUH_API_URL` defaults to `https://localhost:55000`, `WAZUH_API_CA` names the authority of the API certificate when it is not the self signed one |
| `--alerts`, `--list`, `--state`, `--api-key-file` | Wazuh paths | Where the files are |

### What each verdict becomes in the list

The list holds one line per address, `address:verdict`. IPv6 keys are quoted.

| Verdict | In the list | Rule |
|---|---|---|
| malicious | Until its `valid_until` | 101310, level 12 |
| suspicious | While its `valid_until` lies ahead | 101311, level 7 |
| known_service | For a day after the lookup | 101312, level 2, which quiets failed logins, web and attack alerts. Never applied to a successful login |
| not_seen | Not listed | none |
| not checked | The earlier line stays and the next run tries again. After `bad_response` the address is asked for again only when an alert or `--file` names it an hour later or more | none |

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
- integratord runs one integration at a time and waits for it, up to 20 seconds per alert, see
  [When a lookup fails](#when-a-lookup-fails).
- When the allowance is used up, the integration stops calling the API until it resets and sends a
  "not checked" event (rule 101306) for each alert meanwhile. Your plan also limits the addresses per
  hour, see the [API documentation](https://whatoblock.com/documentation/ip-lookup-api). Past it the same
  happens with `rate_limited`, until the hour has room again.
- Every alert of the chosen groups with a new public address costs a lookup. integratord sends them one
  at a time, a few a second at most, and the API answers about one a second: a burst of alerts from
  many addresses is looked up over the following minutes.
- Integrations run as the wazuh user, which cannot write to `/var/ossec/var`. The answer cache is
  `/var/ossec/tmp/whatoblock-cache.db`, which the manager empties when it restarts.
- Numbers in the event, such as the score, are strings in the alert.
- A list key matches only the same text, so the list holds a line for every spelling the alerts wrote
  (`192.0.2.1`, `::ffff:192.0.2.1`). All spellings of one address share one lookup an hour.

## Troubleshooting

- Errors of the integration go to `/var/ossec/logs/integrations.log`. For more, set
  `integrator.debug=2` in `/var/ossec/etc/local_internal_options.conf` and restart the manager. The
  script then logs each event it sends.
- `Couldn't execute command` in `ossec.log`: both files in `/var/ossec/integrations` need owner
  `root:wazuh` and mode 750.
- To see which rule an event matches, paste its JSON part from the debug log into
  `/var/ossec/bin/wazuh-logtest`.
- `whatoblock-cdb` prints a JSON summary. Exit status 2 means some addresses were not checked (the
  summary lists the reasons), 1 that the ruleset reload failed, 3 that another run was still going, 4 that the alerts, key or `--file` file could not be read. A
  failed reload is tried again on the next run, and the addresses not checked too.
- `413 batch_too_large`: `--batch-size` is above your plan's addresses per request.

## wazuh-docker

The manager container writes `/var/ossec/etc/ossec.conf` again from
`config/wazuh_cluster/wazuh_manager.conf` of the deployment each time it starts. Put the `<integration>`
block, or the `<list>` line of the CDB way, into that file, then run `docker compose restart wazuh.manager`. The
rules, the key, `/var/ossec/integrations`, `/var/ossec/logs` and the lists are kept in volumes, but
`/usr/local/sbin`, `/var/ossec/var` and `/var/ossec/tmp` are not. Install the builder into
`/var/ossec/integrations/whatoblock-cdb` instead, keep its state in `/var/ossec/logs`, and run it from
the cron of the host, with the Wazuh API login in the root only file
`/etc/whatoblock/wazuh-cdb.env` (mode 600, the lines `WAZUH_API_USER=whatoblock-cdb` and
`WAZUH_API_PASSWORD=...`), so the password never shows on a command line
(`single-node-wazuh.manager-1` is the manager container of the single node deployment):

```text
20 * * * * root docker exec --env-file /etc/whatoblock/wazuh-cdb.env single-node-wazuh.manager-1 /var/ossec/integrations/whatoblock-cdb --state /var/ossec/logs/whatoblock-cdb.json --reload
```

The answer cache of `custom-whatoblock` starts empty each time the container is created again.

## Upgrade from 1.0.0

Install the files again with the commands above, on every node, and restart the manager so analysisd
loads the new rules. Nothing changes in `ossec.conf`, and the state of the builder is kept. The answer cache starts
empty, as the manager empties `/var/ossec/tmp` when it restarts.

The rule ids moved from 100900 to 100912 to 101300 to 101312, as 100900 to 100916 are taken by other
integrations of the Wazuh community repository. Change any local rule, filter or dashboard that names
the old ids.

The list rules moved to their own file, `whatoblock_cdb_rules.xml`, so that the custom integration
way no longer logs warning 7616 at each start. With the CDB list, install that file too.

## Uninstall

1. Remove the `<integration>` block, or the `<list>etc/lists/whatoblock</list>` line, from `ossec.conf`
   and restart the manager.
2. Remove the files and the cron line:

   ```sh
   rm -f /var/ossec/integrations/custom-whatoblock /var/ossec/integrations/custom-whatoblock.py \
     /var/ossec/etc/rules/whatoblock_rules.xml /var/ossec/etc/rules/whatoblock_cdb_rules.xml \
     /var/ossec/etc/whatoblock.key \
     /var/ossec/tmp/whatoblock-cache.db /usr/local/sbin/whatoblock-cdb /etc/cron.d/whatoblock-cdb \
     /var/ossec/etc/lists/whatoblock /var/ossec/etc/lists/whatoblock.cdb \
     /var/ossec/var/whatoblock-cdb.json /var/ossec/var/whatoblock-cdb.json.lock
   ```

3. Restart the manager again, then delete the Wazuh API user `whatoblock-cdb` and its role, and the
   whatoblock API key in your account.

With wazuh-docker, remove the block or the line from `wazuh_manager.conf`, the files from the volumes
(`/var/ossec/integrations/whatoblock-cdb` and `/var/ossec/logs/whatoblock-cdb.json*` included) and the cron line and
`/etc/whatoblock/wazuh-cdb.env` from the host.

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements-test.txt
.venv/bin/pytest
.venv/bin/ruff check . && .venv/bin/ruff format --check .
xmllint --noout rules/*.xml ossec-integration.xml
```

The tests run the scripts against sample alerts and answers recorded from the API on 17 December 2026,
offline, with a real Unix socket in place of analysisd. In the answers, the addresses are documentation
addresses and the sample hashes are placeholders.
The entries refused partway in `batch-quota-partway.json` follow the documented shape, as no
recording of one exists.
