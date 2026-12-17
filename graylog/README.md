# whatoblock IP Intelligence for Graylog

A Graylog content pack that looks up the source address of each message in the
[whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api) as it is processed, and
adds the verdict to the message as `whatoblock_` fields.

The pack holds:

- the data adapter `whatoblock`, an HTTP JSONPath adapter that sends `GET /v1/ip/{address}` with your API key
  in the `X-API-Key` header,
- the cache `whatoblock`, which keeps each answer for an hour,
- the lookup table `whatoblock`,
- the pipeline `whatoblock` with the rules `whatoblock lookup` and `whatoblock suspicious expired`, connected
  to the Default Stream.

## Requirements

- Graylog Open 7.2 or later. Tested with Graylog Open 7.2.3, MongoDB 7.0 and OpenSearch 2.19.9 in December
  2026.
- Messages with the source address in the field `source_ip`, the name the Graylog Information Model uses.
  See Another address field below for other names.
- A whatoblock API key. Every address looked up counts as one lookup, also when it is `not_seen`. Create a
  separate key for Graylog on your profile, so you can revoke it alone.

## Install

1. Allow the API address. Graylog refuses lookups to addresses that are not on its URL allowlist. Under
   System, Configurations, URL allowlist, add an entry of the type Regex with the value
   `^https://api\.whatoblock\.com/v1/ip/.*$`.
2. Under System, Content Packs, upload `whatoblock-content-pack.json`, then install it. The installation asks
   for the parameter `API_KEY`: your whatoblock API key.
3. Under System, Configurations, Message Processors, check that the Pipeline Processor runs after the Message
   Filter Chain, which is the default, so the pipeline sees the fields your inputs and extractors set.
4. Test it under System, Lookup Tables, `whatoblock`, with an address such as `1.1.1.1`. Each test costs one
   lookup.

Graylog keeps the key in plain text: in the adapter settings, which every user who may read lookup tables
sees, and in the record of the content pack installation. To keep it only in the adapter, install the pack
with any placeholder as `API_KEY`, then edit the data adapter `whatoblock` and enter the key as the value of
the `X-API-Key` header.

## What each verdict becomes

The rule `whatoblock lookup` sets these fields on every message with a valid address in `source_ip`:

| Field | Value |
|---|---|
| `whatoblock_verdict` | `malicious`, `suspicious`, `known_service`, `not_seen`, or `not_checked` when the lookup failed |
| `whatoblock_reasons` | the reason codes, such as `c2_server` or `malicious_earlier` |
| `whatoblock_score` | 0 to 100, to sort within one verdict |
| `whatoblock_valid_until` | when the verdict stops holding if nothing new is recorded, for malicious and suspicious |
| `whatoblock_evidence_url` | the address on IP Intelligence, for IPv4 addresses |

The rule `whatoblock suspicious expired` adds `whatoblock_expired: true` to a suspicious verdict whose
`valid_until` has passed when the message is processed. A fresh answer's `valid_until` always lies ahead, so this
only marks an answer the lookup cache kept past its end: treat it as context, not as a new indicator.

| Verdict | Use it to | Search |
|---|---|---|
| malicious | alert or block | `whatoblock_verdict:malicious` |
| suspicious, current | review, raise the priority | `whatoblock_verdict:suspicious AND NOT whatoblock_expired:true` |
| suspicious, expired | context | `whatoblock_expired:true` |
| known_service | lower or close, a scanner project, crawler, resolver or CDN we recognise | `whatoblock_verdict:known_service` |
| not_seen | nothing, it is no proof that the address is clean | |
| not_checked | the lookup failed: never read it as clean | `whatoblock_verdict:not_checked` |

Act on the verdict, never on the score. For alerts, create an event definition with a filter such as
`whatoblock_verdict:malicious`.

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
  denies, rather than to all messages.
- No retry. A refused or failed lookup is remembered for 5 seconds, then the next message with that address
  asks again. The adapter does not read `Retry-After`.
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
  - `code=401`: the key in the adapter header is wrong or was deleted.
  - `code=429`: too many lookups at once, or the allowance is used up. See Limits and caveats.
- No `whatoblock_` fields at all: check that the pipeline is connected to the stream of the messages, that
  the messages have `source_ip`, and the Message Processors order.
- Test a rule on a single message with the pipeline simulator under System, Pipelines. A simulation looks
  the address up for real.
