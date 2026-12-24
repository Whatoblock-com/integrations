# whatoblock IP Intelligence for SpiderFoot

A [SpiderFoot](https://github.com/smicallef/spiderfoot) module, `sfp_whatoblock`, that checks the IP addresses
and netblocks a scan finds against the
[whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api).

An address with a `malicious` verdict becomes a `MALICIOUS_IPADDR` event (or the affiliate, netblock or subnet
variant) with the score, the reasons, `valid_until` and a link to the evidence. Every answer with evidence also
becomes a `RAW_RIR_DATA` event that holds the verdict, so `suspicious` and `known_service` addresses are on record
without being called malicious.

## Requirements

- SpiderFoot 4.0. Tested with SpiderFoot 4.0 (git tag `v4.0`, Python 3.8) in December 2026.
- `requests`, which SpiderFoot already installs.
- A whatoblock API key. Any key from your [profile](https://dash.whatoblock.com/profile) works.

## Install

1. Copy `modules/sfp_whatoblock.py` into the `modules` folder of your SpiderFoot installation:

   ```sh
   cp modules/sfp_whatoblock.py /path/to/spiderfoot/modules/
   ```

   With Docker, copy it into the image or mount it, for example
   `-v $PWD/modules/sfp_whatoblock.py:/home/spiderfoot/modules/sfp_whatoblock.py:ro`.
2. Restart SpiderFoot (`sf.py -l 127.0.0.1:5001`, or the container). SpiderFoot reads its modules only at start.
3. In the web interface open Settings, find whatoblock in the module list, paste your API key and save.
   SpiderFoot keeps the key in its own database, like the keys of its other modules.
4. Check that the module is there: `python3 sf.py -M | grep whatoblock`.

To remove the module, delete the file and restart SpiderFoot. Its saved settings stay in the database and do no harm.

## Use

In a new scan, pick whatoblock under By Module, or choose the Investigate or Passive use case, which include it.
From the command line:

```sh
python3 sf.py -s <IPv4 address> -m sfp_whatoblock
python3 sf.py -s <IPv4 netblock, for example a /24> -m sfp_whatoblock
python3 sf.py -s <domain> -m sfp_dnsresolve,sfp_whatoblock
```

Use your own targets. Documentation addresses such as 192.0.2.10 are skipped without a request, so a scan of one
shows nothing. `sf.py` uses the settings saved in the web interface, the API key included. In SpiderFoot 4.0, `sf.py` reads a
target without a dot as a user name, so an IPv6 address or netblock given with `-s` is not scanned as one. Start
IPv6 scans from the web interface.

The module watches `IP_ADDRESS`, `IPV6_ADDRESS`, `AFFILIATE_IPADDR`, `AFFILIATE_IPV6_ADDRESS`, `NETBLOCK_OWNER`,
`NETBLOCKV6_OWNER`, `NETBLOCK_MEMBER` and `NETBLOCKV6_MEMBER`, so other modules that find addresses feed it.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `api_key` | empty | Your whatoblock API key. Required. |
| `checkaffiliates` | on | Also check affiliate addresses. |
| `netblocklookup` | on | Check netblocks owned by the target. One request lists every address we saw in the netblock. |
| `maxnetblock` | 24 | Largest owned IPv4 netblock to check, as a prefix length. The API accepts up to /16. |
| `maxv6netblock` | 120 | Largest owned IPv6 netblock to check. The API accepts up to /48. |
| `subnetlookup` | off | Check the subnets the target is part of. Every address we saw there counts as a lookup. |
| `maxsubnet` | 24 | Largest IPv4 subnet to check. |
| `maxv6subnet` | 120 | Largest IPv6 subnet to check. |
| `maxlookups` | 25 | Most lookups one scan may use. 0 means no limit. |

## Events produced

| Verdict | Events |
| --- | --- |
| `malicious` | `MALICIOUS_IPADDR` for a target address (IPv4 and IPv6), `MALICIOUS_AFFILIATE_IPADDR` for an affiliate, `MALICIOUS_NETBLOCK` or `MALICIOUS_SUBNET` for an address listed in a netblock, and `RAW_RIR_DATA` |
| `suspicious` | `RAW_RIR_DATA` only |
| `known_service` | `RAW_RIR_DATA` only |
| `not_seen` | nothing |

A malicious event reads like this:

```text
whatoblock [192.0.2.10]
Verdict: malicious, score 91
Reasons: c2_server, scanning
Valid until: 2027-01-05T02:00:00Z
<SFURL>https://whatoblock.com/tcp-udp-scanner/ip?q=192.0.2.10</SFURL>
```

The `RAW_RIR_DATA` event is JSON with `ip`, `verdict`, `score`, `reasons`, `earlier_reasons`, `valid_until`,
`expired`, `first_seen`, `last_seen` and `evidence_url`. It leaves out the host name and the text an address sent
to our sensors, because other SpiderFoot modules read `RAW_RIR_DATA` for host names, email addresses and names, and
that text is written by whoever runs the address.

Details:

- The verdict decides, never the score. The score only ranks addresses within one verdict.
- An answer can arrive after its `valid_until` has passed. A malicious verdict is then treated as expired: no
  malicious event, and `expired` is true in `RAW_RIR_DATA`.
- The evidence link is there for IPv4 addresses that were looked up one by one. The API has no evidence page for
  IPv6 yet, and netblock lists carry no link.
- Netblock lists carry no `valid_until`. Look the address up on its own for that and for ports, CVE tags and C2 links.
- An address inside a netblock the module already listed in full is not looked up again. When the netblock did
  not list it, we did not see it, and the module adds nothing.
- Reason codes added to the API later show up as they come. The module does not need an update for them.

## Lookup cost

- Each address looked up counts one lookup against your allowance, also when the answer is `not_seen`. The included
  allowance is 25 to 100 lookups a day, depending on your plan. Scans that check many addresses are better served by
  an [API plan](https://whatoblock.com/pricing#api-plans).
- Your plan also limits the addresses per hour, see the [API documentation](https://whatoblock.com/documentation/ip-lookup-api).
  A scan that reaches it gets 429 `rate_limited` with a long wait and stops looking up, see Errors.
- A netblock costs one lookup per address it lists, and at least 1 per page. A /24 where we saw 3 addresses costs 3
  when they come on one page. A page that lists nothing but points to the next one still costs 1.
- `maxlookups` caps what one scan uses. When the scan reaches it, the log says so once and further addresses are not
  checked. Netblock lists are cut to what is left. A request that failed before the API could count it, such as a
  refused one or a 502, is given back. One that may have been counted, such as a timeout, a cut or malformed answer,
  a 503 or a 504, is not.
- Addresses the API treats as not globally routable are not sent: private, loopback, link local, shared (CGNAT),
  reserved, benchmarking, documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, 3fff::/20) and
  multicast addresses, and IPv6 addresses outside 2000::/3. The API has no data on them and does not count them.
- An IPv6 address that carries an IPv4 address (mapped, NAT64 64:ff9b::/96, 6to4 2002::/16 and Teredo 2001::/32) is
  looked up as that IPv4 address, as the API answers it, and only when the IPv4 address is routable. A netblock is
  sent only when its first and last address are routable. Netblocks written in such IPv6 forms are not sent: the
  API lists ranges as written and has no addresses there. Their addresses are still looked up when other modules
  report them.
- An address is looked up at most once per scan, whichever modules report it, also after a failed lookup.
  One case counts twice: when an address is looked up on its own first and its netblock comes later, the netblock
  list holds the address again and the API counts it again. Addresses that come after their netblock are not
  looked up again.
- The module sends at most one request per second, the rate every account allows.

## Errors

A failed lookup never reads as a clean address: the address is logged as not checked and gets no event.

| Answer | What the module does |
| --- | --- |
| 401 | Logs that the key was refused and stops for this scan. Repeated refused keys can block the client address for a while, so it sends no further request with that key. |
| 403 | Logs it and stops for this scan: the account, or the client address, may not use the API. |
| 429 `quota_exhausted` | Logs when the allowance resets and stops for this scan. It never waits for the reset. |
| 429 `rate_limited` | Waits `Retry-After` (seconds or an HTTP date, 1 second when missing) and tries again, at most twice. When the API asks to wait more than 60 seconds, it stops for this scan. |
| 503 with `Retry-After` of at most 60 seconds | Waits and tries again, at most twice. A longer `Retry-After` leaves the address not checked. |
| 502, 504, other 5xx without `Retry-After` | The address is not checked. No retry: these ask for a backoff longer than a scan should wait for one address. |
| 400 `invalid_cursor` while listing a netblock | The rest of that netblock is not checked. The module does not start the list again, because that would count the addresses already listed a second time. |
| Redirect | Not followed, so the key never goes to another host. The address is not checked. |
| No complete answer within about 40 seconds, an incomplete, malformed or non JSON answer, one larger than 1 MiB | The address is not checked. |

After 3 failed lookups in a row the module stops for the scan, so a broken connection does not slow the scan
down address by address. It also stops when 2 requests it gave up on are still being answered. A retry carries the
same `Idempotency-Key` as the first try. A stopped scan does not wait for a slow answer.

The module sends the key only in the `X-API-Key` header, only to `https://api.whatoblock.com`, and never logs it.
It uses the SOCKS proxy set in SpiderFoot's settings, like the other modules.

## Troubleshooting

- whatoblock is missing from the module list: the file is not in `modules/` or SpiderFoot was not restarted.
  `python3 sf.py -M` lists what loaded.
- An IPv6 scan from `sf.py` finds nothing: see Use above, start it from the web interface.
- `You enabled sfp_whatoblock but did not set an API key!`: save the key under Settings, whatoblock.
- `whatoblock API refused the API key (401)`: the key is wrong or was deleted. Copy it again from your profile.
  Repeated refused keys can block the client address for a while, so wait before the next scan if you tried
  several wrong keys.
- `whatoblock API 429 quota_exhausted`: the allowance is used up. The message says when it resets.
- `Reached maxlookups`: the scan used the lookups you allowed. Raise `maxlookups` or narrow the scan.
- `not checked: whatoblock API 503 unavailable` or `502`: the API was busy or restarting. Run the scan again later.
- `did not answer in time`: the network between SpiderFoot and the API is slow or blocked. Check the proxy settings.
- Building SpiderFoot 4.0 from source today fails at PyYAML 5.4.1 with `AttributeError: cython_sources`. Install
  `cython<3` first and then `pip install --no-build-isolation pyyaml==5.4.1` before the other requirements. This is
  a SpiderFoot build issue, not one of this module.

## Tests

The tests follow SpiderFoot's own layout and run inside a SpiderFoot checkout with its test requirements:

```sh
git clone --branch v4.0 https://github.com/smicallef/spiderfoot.git
cd spiderfoot
pip install -r requirements.txt flake8==3.9.2 pytest==6.2.5 responses==0.14.0
cp /path/to/integrations/spiderfoot/modules/sfp_whatoblock.py modules/
cp /path/to/integrations/spiderfoot/test/unit/modules/test_sfp_whatoblock.py test/unit/modules/
mkdir -p test/integration/modules
cp /path/to/integrations/spiderfoot/test/integration/modules/test_sfp_whatoblock.py test/integration/modules/
python3 -m pytest test/unit/modules/test_sfp_whatoblock.py test/integration/modules/test_sfp_whatoblock.py
flake8 modules/sfp_whatoblock.py test/unit/modules/test_sfp_whatoblock.py
```

For flake8 with every plugin SpiderFoot's `setup.cfg` selects, install `test/requirements.txt` instead.
The unit tests run offline against mocked answers with documentation addresses. The integration test makes one real
lookup and runs only when `WHATOBLOCK_API_KEY` is set.

## License

Apache License 2.0, see [LICENSE](../LICENSE). SpiderFoot itself is MIT licensed.
