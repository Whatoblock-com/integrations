# whatoblock IP Intelligence for Graylog

A Graylog content pack that looks up the source address of each message in the
[whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api) as it is processed, and
adds the verdict to the message as `whatoblock_` fields.

The pack holds:

- the data adapter `whatoblock`, an HTTP JSONPath adapter that sends `GET /v1/ip/{address}` with your API key
  as a bearer token in the `Authorization` header,
- the cache `whatoblock`, which keeps each answer for an hour,
- the lookup table `whatoblock`,
- the pipeline `whatoblock` with the rules `whatoblock lookup` and `whatoblock expired`, connected to the
  Default Stream.

## Requirements

- Graylog Open 7.2 or later. Tested with Graylog Open 7.2.3, MongoDB 7.0 and OpenSearch 2.19.9 in December
  2026. Revision 2 of the pack was tested again on Graylog Open 7.2.3 against a mock API.
- Messages with the source address in the field `source_ip`, the name the Graylog Information Model uses.
  See Another address field below for other names.
- A whatoblock API key. Every address looked up counts as one lookup, also when it is `not_seen`. Create a
  separate key for Graylog on your profile, so you can revoke it alone.

## Install

1. Allow the API address. Graylog refuses lookups to addresses that are not on its URL allowlist. Under
   System, Configurations, URL allowlist, add an entry of the type Regex with the value
   `^https://api\.whatoblock\.com/v1/ip/.*$`.
2. Under System, Content Packs, upload `whatoblock-content-pack.json`, then install it. The installation asks
   for the parameter `API_KEY`: enter the word `Bearer`, a space and your whatoblock API key.
3. Under System, Lookup Tables, Data Adapters, edit `whatoblock`, set Custom Error TTL to 5 minutes and save.
   A content pack cannot carry this setting. Without it Graylog asks again 5 seconds after a refused lookup,
   see Limits and caveats.
4. Under System, Configurations, Message Processors, check that the Pipeline Processor runs after the Message
   Filter Chain, which is the default, so the pipeline sees the fields your inputs and extractors set.
5. Test it under System, Lookup Tables, `whatoblock`, with the documentation address `192.0.2.1`. The answer
   is `not_seen` and costs no lookup, and it shows that the allowlist and the key work.

Graylog keeps the key in plain text: in the adapter settings, which every user who may read lookup tables
sees, and in the record of the content pack installation. To keep it only in the adapter, install the pack
with any placeholder as `API_KEY`, then edit the data adapter `whatoblock` and enter `Bearer`, a space and the
key as the value of the `Authorization` header.

## What each verdict becomes

The rule `whatoblock lookup` sets these fields on every message with a valid address in `source_ip`:

| Field | Value |
|---|---|
| `whatoblock_verdict` | `malicious`, `suspicious`, `known_service`, `not_seen`, or `not_checked` when the lookup failed |
| `whatoblock_reasons` | the reason codes, such as `c2_server` or `malicious_earlier` |
| `whatoblock_score` | 0 to 100, to sort within one verdict |
| `whatoblock_valid_until` | when the verdict stops holding if nothing new is recorded, for malicious and suspicious |
| `whatoblock_evidence_url` | the address on IP Intelligence, for IPv4 addresses |

The rule `whatoblock expired` adds `whatoblock_expired: true` to a malicious or suspicious verdict whose
`valid_until` has passed when the message is processed. The cache keeps an answer for an hour, and the API can
also answer with a `valid_until` that passed shortly before, in the minutes before its next update. Treat an
expired verdict as context, not as a new indicator.

| Verdict | Use it to | Search |
|---|---|---|
| malicious, current | alert or block | `whatoblock_verdict:malicious AND NOT whatoblock_expired:true` |
| suspicious, current | review, raise the priority | `whatoblock_verdict:suspicious AND NOT whatoblock_expired:true` |
| malicious or suspicious, expired | context | `whatoblock_expired:true` |
| known_service | lower or close, a scanner project, crawler, resolver or CDN we recognise | `whatoblock_verdict:known_service` |
| not_seen | nothing, it is no proof that the address is clean | |
| not_checked | the lookup failed: never read it as clean | `whatoblock_verdict:not_checked` |

Act on the verdict, never on the score. For alerts, create an event definition with a filter such as
`whatoblock_verdict:malicious AND NOT whatoblock_expired:true`.

Messages without `source_ip`, or with a value that is not an IPv4 or IPv6 address, are left as they are.
IPv6 addresses work.

## Another address field

Edit the rule `whatoblock lookup` under System, Pipelines, Manage rules, and replace `source_ip` with your
field, in both places. The rule as installed:

```
rule "whatoblock lookup"
when
  has_field("source_ip") && is_ip(to_ip($message.source_ip, "invalid"))
then
  let answer = lookup("whatoblock", to_string($message.source_ip));
  set_field(field: "whatoblock_verdict", value: answer["verdict"], default: "not_checked");
  set_field("whatoblock_score", answer["score"]);
  set_field("whatoblock_reasons", answer["reasons"]);
  set_field("whatoblock_valid_until", answer["valid_until"]);
  set_field("whatoblock_evidence_url", answer["evidence_url"]);
end
```

To look up only the messages of one stream, connect the pipeline to that stream instead of the Default
Stream under System, Pipelines.

## Limits and caveats

- One request per address. The HTTP JSONPath adapter can only send a GET for one key, so it cannot use the
  batch endpoint. The cache answers repeats for an hour, and every new address costs a lookup.
- Bursts of new addresses fail. Graylog looks up the addresses of several messages at the same time, and
  the API answers one request at a time per account, or 3 at a time with an API plan, and about 1 a second.
  In our lab 26 messages with new addresses that arrived together got 4 answers and 22 `429 rate_limited`
  refusals, all marked `not_checked`. The same 26 addresses, one a second, were all answered. Connect the
  pipeline to a stream that carries only the messages worth a lookup, such as failed logins or firewall
  denies, rather than to all messages. Your plan also limits the addresses per hour, see the
  [API documentation](https://whatoblock.com/documentation/ip-lookup-api). Past it every new address is
  marked `not_checked` until the hour has room again.
- No retry. A refused or failed lookup is remembered for the Custom Error TTL, 5 minutes with the setting from
  Install, then the next message with that address asks again. The setting holds every failure, also a
  `429 rate_limited` refusal in a burst. The adapter does not read `Retry-After`.
- A wrong key or a used up allowance is not remembered across addresses: each new address sends its own
  request and is refused again. Repeated refused keys can block the client address for a while, for every
  tool that reaches the API from it. When many messages get `not_checked`, fix the key, or stop the pipeline
  until the allowance resets.
- Graylog follows redirects, and the URL allowlist checks only the first address of a lookup. In our lab a
  redirect to an address outside the allowlist was followed and its answer was stored as the verdict. The key
  travels in the `Authorization` header, which Graylog drops when a redirect leads to another host or from
  https to http, so the key itself stays with the API. The API never redirects a lookup. To keep any other
  host out, allow outbound connections from Graylog to `api.whatoblock.com` only, on port 443: in our lab a
  redirect to a blocked address ended as `not_checked`.
- The cache keeps every answer for an hour, whatever its `valid_until`. `whatoblock_expired` is worked out
  when each message is processed.
- Private and reserved addresses are looked up too. The API answers them `not_seen` without counting them,
  but each one is still a request. To skip them, add conditions such as
  `&& !cidr_match("10.0.0.0/8", to_ip($message.source_ip))` to the rule.
- Fields are set when a message is processed. A later lookup of the same address changes only messages that
  arrive after it.
- The API key is stored in plain text, see Install.

## Troubleshooting

- Every message gets `whatoblock_verdict: not_checked`: test the lookup table under System, Lookup Tables.
  A failure shows up in the server log as `HTTP request for key <address> failed` with the status code, and
  as a system notification for an address missing from the URL allowlist.
  - `code=401`: the `Authorization` header of the adapter is not `Bearer`, a space and your key, or the key
    was deleted. Graylog asks again for every new address: repeated refused keys can block the client
    address for a while.
  - `code=429`: too many lookups at once, or the hourly limit or the allowance is used up. See Limits and caveats.
- No `whatoblock_` fields at all: check that the pipeline is connected to the stream of the messages, that
  the messages have `source_ip`, and the Message Processors order.
- Test a rule on a single message with the pipeline simulator under System, Pipelines. A simulation looks
  the address up for real.

## Upgrade from revision 1

Under System, Content Packs, uninstall revision 1, then upload and install revision 2, and set the Custom
Error TTL as in Install. In our lab this replaced the adapter, the cache, the table, the rules and the
pipeline. Revision 2 sends the key as a bearer token, so Graylog drops it on a redirect to another host,
marks expired malicious verdicts too, and renames the rule `whatoblock suspicious expired` to
`whatoblock expired`.
