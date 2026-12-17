# whatoblock IP Intelligence for Shuffle

A [Shuffle](https://github.com/Shuffle/Shuffle) workflow that receives Wazuh alerts by webhook, looks up the
source address of each alert in the
[whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api) and branches on the
verdict.

Shuffle builds the API app itself from our OpenAPI description, so there is no code to install. You get:

- the app `Whatoblock IP Intelligence`, created in Shuffle from the OpenAPI description,
- `whatoblock-wazuh-alert-verdict.json`, the workflow to import.

## Requirements

- Shuffle 2.3 on premises. Tested with Shuffle 2.3.0 in December 2026.
- A Wazuh 4.x manager that sends alerts with its `shuffle` integration. The workflow was tested with alerts
  sent by the `shuffle` integration script of Wazuh 4.14.1.
- A whatoblock API key. Every alert that reaches the lookup costs one lookup, also when the answer is
  `not_seen`. Create a separate key for Shuffle on your profile, so you can revoke it alone.

## Create the app

1. Download the OpenAPI description from
   [https://whatoblock.com/openapi/ip-lookup-api.json](https://whatoblock.com/openapi/ip-lookup-api.json).
2. In Shuffle, open Apps, My Apps, Create an App, Upload OpenAPI or Swagger, and upload the file.
3. In the App Creator that opens, check under Authentication that it says API key, with the key
   `X-API-Key` and the field type Header.
4. Click Save API. Shuffle builds the app in a few seconds. Its name is `Whatoblock_IP_Intelligence`.

The workflow finds the app by that name, so do not rename the app.

## Import the workflow

1. Open Workflows and import `whatoblock-wazuh-alert-verdict.json`.
2. Open the workflow and click the `lookup` node. Under Authentication, add one: `apikey` is your whatoblock
   API key, `url` is `https://api.whatoblock.com`. Select it and click Save.

   The import does not keep an authentication and Shuffle shows no warning about it. Without one every
   lookup is answered `401` and ends in `not_checked`.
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
`all_fields.data.srcip`, the field the syslog decoders fill. For Suricata alerts change the `ip` parameter of
the `lookup` node to `$exec.all_fields.data.src_ip`.

## What each verdict becomes

| Node | Runs when | `decision` |
|---|---|---|
| `malicious` | the verdict is malicious | `block` |
| `suspicious` | the verdict is suspicious and its `valid_until` lies ahead | `review` |
| `suspicious_expired` | the verdict is suspicious and its `valid_until` has passed, which a fresh answer never has (a safety net for a delayed run) | `context` |
| `known_service` | the verdict is known_service, a scanner project, crawler, resolver or CDN we recognise | `suppress` |
| `not_checked` | the API answered anything but 200, or did not answer | `not_checked` |
| none | the verdict is not_seen, or the alert has no address in `data.srcip` | |

The branches test the verdict and never the score. Private and reserved addresses are answered `not_seen`
and are not counted.

The five end nodes are Shuffle Tools `repeat_back_to_me` actions that return what the next step needs:

```json
{
  "decision": "block",
  "ip": "196.188.57.4",
  "verdict": "malicious",
  "reasons": ["c2_server", "malicious_behaviour", "exploit_attempt", "scanning"],
  "valid_until": "2027-01-05T22:00:00Z",
  "evidence_url": "https://whatoblock.com/tcp-udp-scanner/ip?q=196.188.57.4",
  "wazuh_alert_id": "1765972800.1",
  "wazuh_rule_id": "5760"
}
```

`not_checked` returns `status`, `error` (the API error code), `message` and `retry_after` instead. Replace
the end nodes, or add nodes after them, with what you do with each decision: a Wazuh active response, a
TheHive alert, a ticket or a chat message.

## Limits and caveats

- The generated app returns every HTTP answer as a successful action. The workflow checks the status
  itself: only a 200 reaches a verdict branch. A refused or failed lookup ends in `not_checked`, never in a
  verdict.
- Shuffle runs several executions at once, 5 by default. The API answers one request at a time per account,
  or 3 at a time with an API plan, and about 1 a second. In our lab 2 of 6 alerts that arrived in the same
  second were answered `429 rate_limited` with `Retry-After: 1` and ended in `not_checked`. The workflow
  does not retry. Send fewer alerts, use an API plan, or rerun the executions that ended in `not_checked`.
- There is no cache. An address that appears in many alerts costs a lookup each time.
- Shuffle stores the decrypted API key in clear in its execution records in its OpenSearch database, while
  its API and UI hide it. Limit who can read that database, and revoke the key when you remove Shuffle.
- The webhook takes unauthenticated POST requests, and the Wazuh integration cannot add a header. Keep the
  Shuffle port reachable from the Wazuh manager only.
- `suspicious_current` compares `valid_until` with the time of the execution in UTC.
- The workflow refers to the nodes by their labels, such as `$lookup.body.verdict`. Renaming a node breaks
  the branches after it.

## Troubleshooting

- `not_checked` with status `401`: the `lookup` node has no authentication, or the key is wrong. See
  Import the workflow.
- `not_checked` with status `429` and `quota_exhausted`: the allowance is used up. `message` says when it
  resets.
- The workflow shows "Trigger Webhook needs to be started": click the trigger and Start.
- Nothing runs: open the workflow, Debug, and check the executions. A branch condition that was not met is
  shown as a skipped node with its reason.
