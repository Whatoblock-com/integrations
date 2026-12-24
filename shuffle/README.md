# whatoblock IP Intelligence for Shuffle

A [Shuffle](https://github.com/Shuffle/Shuffle) workflow that receives Wazuh alerts by webhook, looks up the
source address of each alert in the
[whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api) and branches on the
verdict.

Shuffle builds the API app itself from our OpenAPI description, so there is no app code to install. You get:

- the app `Whatoblock IP Intelligence`, created in Shuffle from the OpenAPI description,
- `whatoblock-wazuh-alert-verdict.json`, the workflow to import. A short Python step of Shuffle Tools in it
  checks the address before the lookup.

## Requirements

- Shuffle 2.3 on premises. Tested with Shuffle 2.3.0 in December 2026, this version of the workflow against a
  mock API.
- A Wazuh 4.x manager that sends alerts with its `shuffle` integration. The workflow was tested with alerts
  sent by the `shuffle` integration script of Wazuh 4.14.1.
- A whatoblock API key. Every alert that reaches the lookup costs one lookup, also when the answer is
  `not_seen`. Create a separate key for Shuffle on your profile, so you can revoke it alone.

## Create the app

1. Download the OpenAPI description from
   [https://whatoblock.com/openapi/ip-lookup-api.json](https://whatoblock.com/openapi/ip-lookup-api.json).
2. In Shuffle, open Apps, My Apps, Create an App, Upload OpenAPI or Swagger, and upload the file.
3. In the App Creator that opens, change Authentication from API key to Bearer auth. The app then sends the
   key in the `Authorization` header, which is dropped when a redirect leads to another host or from https
   to http. Leave everything else as it is.
4. Click Save API. Shuffle builds the app in a few seconds. Its name is `Whatoblock_IP_Intelligence`.

The workflow finds the app by that name, so do not rename the app. If you created the app with API key
authentication before, delete it under Apps and create it again as above.

## Import the workflow

1. Open Workflows and import `whatoblock-wazuh-alert-verdict.json`.
2. Open the workflow and click the `lookup` node. Under Authentication, add one: `apikey` is your whatoblock
   API key, `url` is `https://api.whatoblock.com`. Select it and click Save.

   The import does not keep an authentication and Shuffle shows no warning about it. Without one every
   lookup is answered `401` and ends in `not_checked`. The node checks the certificate of the API
   (`ssl_verify` is True): keep it on.
3. Click the `wazuh_alerts` webhook trigger, click Start and copy its URL.

## Send Wazuh alerts to it

Add an integration block to `/var/ossec/etc/ossec.conf` on the Wazuh manager and restart it with
`systemctl restart wazuh-manager`:

```xml
<integration>
  <name>shuffle</name>
  <hook_url>http://shuffle.example.org:3001/api/v1/hooks/webhook_TRIGGER_ID</hook_url>
  <group>authentication_failed,attack,web</group>
  <alert_format>json</alert_format>
</integration>
```

Choose the alerts with `<group>`, `<level>` or `<rule_id>`. Keep the choice narrow: each alert is one
lookup. Wazuh posts the alert under `all_fields`. The workflow reads the address from
`all_fields.data.srcip`, the field the syslog decoders fill. For Suricata alerts, which carry it in
`data.src_ip`, change `srcip` to `src_ip` in both conditions of the branch from `wazuh_alerts` to
`check_address`, and in the line `value = ...` at the top of the `check_address` code.

## Which addresses are looked up

Wazuh decoders take the source field of a log line as it is, so `data.srcip` can hold a network, a hostname
or a private address. Before the lookup, `check_address` makes sure the field holds one IPv4 or IPv6
address that is globally routable, by the same rules as the API. A network such as `203.0.113.0/24`, a
hostname, and a private, reserved or documentation address are not sent: the execution ends there and
`check_address` returns `lookup` `no` with the reason.

## What each verdict becomes

| Node | Runs when | `decision` |
|---|---|---|
| `malicious` | the verdict is malicious and its `valid_until` lies ahead | `block` |
| `malicious_expired` | the verdict is malicious and its `valid_until` has passed | `context` |
| `suspicious` | the verdict is suspicious and its `valid_until` lies ahead | `review` |
| `suspicious_expired` | the verdict is suspicious and its `valid_until` has passed | `context` |
| `known_service` | the verdict is known_service, a scanner project, crawler, resolver or CDN we recognise | `suppress` |
| `not_checked` | the API answered anything but 200, did not answer, or the answer did not come from `https://api.whatoblock.com/v1/ip/`, for example after a redirect | `not_checked` |
| none | the verdict is not_seen, or `data.srcip` holds no single public address | |

The API can answer with a `valid_until` that passed shortly before, in the minutes before its next update. Treat
such a verdict as expired: it is no reason to block.

The branches test the verdict and never the score.

The six end nodes are Shuffle Tools `repeat_back_to_me` actions that return what the next step needs:

```json
{
  "decision": "block",
  "ip": "203.0.113.45",
  "verdict": "malicious",
  "reasons": ["c2_server", "malicious_behaviour", "exploit_attempt", "scanning"],
  "valid_until": "2027-01-05T22:00:00Z",
  "evidence_url": "https://whatoblock.com/tcp-udp-scanner/ip?q=203.0.113.45",
  "wazuh_alert_id": "1765972800.1",
  "wazuh_rule_id": "5760"
}
```

`not_checked` returns `status`, `error` (the API error code), `message` and `retry_after` instead. Replace
the end nodes, or add nodes after them, with what you do with each decision: a Wazuh active response, a
TheHive alert, a ticket or a chat message.

## Limits and caveats

- The app Shuffle builds returns every HTTP answer as a successful action. The workflow checks the status
  and the address of the answer itself: only a 200 from `https://api.whatoblock.com/v1/ip/` reaches a
  verdict branch. A refused or failed lookup ends in `not_checked`, never in a verdict.
- The app follows redirects and has no setting to stop that. The API never redirects a lookup. Should
  anything on the way redirect one, Bearer auth keeps the key from the other host, and its answer ends in
  `not_checked`. In our lab the key reached neither another host nor a plain http address.
- The app has no request timeout of its own. Orborus ends any app action after `SHUFFLE_APP_SDK_TIMEOUT`
  seconds, 300 in Shuffle's compose file, and a lookup that has not answered by then ends in `not_checked`.
  A lower value ends a stalled lookup sooner, for every app.
- Shuffle runs several executions at once, 5 by default. The API answers one request at a time per account,
  or 3 at a time with an API plan, and about 1 a second. In our lab 2 of 6 alerts that arrived in the same
  second were answered `429 rate_limited` with `Retry-After: 1` and ended in `not_checked`. The workflow
  does not retry. Send fewer alerts, use an API plan, or rerun the executions that ended in `not_checked`.
- There is no cache. An address that appears in many alerts costs a lookup each time.
- Shuffle stores the decrypted API key in clear in its execution records in its OpenSearch database, while
  its API and UI hide it. Limit who can read that database, and revoke the key when you remove Shuffle.
- The webhook takes unauthenticated POST requests, and the Wazuh integration cannot add a header. Keep the
  Shuffle port reachable from the Wazuh manager only.
- `malicious_current` and `suspicious_current` compare `valid_until` with the time of the execution in UTC.
- The workflow refers to the nodes by their labels, such as `$lookup.body.verdict`. Renaming a node breaks
  the branches after it.

## Troubleshooting

- `not_checked` with status `401`: the `lookup` node has no authentication, or the key is wrong. See
  Import the workflow. Repeated refused keys can block the client address for a while.
- `not_checked` with status `200`: the answer came from another address than the API, for example through
  a proxy that redirects. The `url` in the result of the `lookup` node shows where.
- `not_checked` with status `429` and `quota_exhausted`: the allowance is used up. `message` says when it
  resets.
- `not_checked` with status `429`, `rate_limited` and a `retry_after` of more than a few seconds: the hourly
  limit of your plan is reached, see the [API documentation](https://whatoblock.com/documentation/ip-lookup-api).
- The workflow shows "Trigger Webhook needs to be started": click the trigger and Start.
- Nothing runs: open the workflow, Debug, and check the executions. A branch condition that was not met is
  shown as a skipped node with its reason. `check_address` shows why an address was not sent.

## Tests

`tests/test_workflow.py` follows the branches of the exported workflow for each kind of answer, offline. It needs
pytest only: run `pytest` in this folder.

## Changes

- December 2026: a malicious answer whose `valid_until` has passed ends in the new node `malicious_expired` with
  the decision `context` instead of `block`. To update, delete the old workflow and import this one.
- December 2026: the app uses Bearer auth and the lookup checks the TLS certificate. `check_address` sends
  only a single globally routable address. Only a 200 from `https://api.whatoblock.com/v1/ip/` reaches a
  verdict branch. `not_checked` now fills `retry_after`. To update, create the app again as in Create
  the app, delete the old workflow and import this one.
