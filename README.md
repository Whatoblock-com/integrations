# whatoblock integrations

Integrations of the [whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api) for
the security tools teams already run. Each one looks up IP addresses and turns the answer into what its tool
understands: tags, indicators, taxonomies, fields or alert levels.

| Tool | Directory | What you get |
|---|---|---|
| MISP | [misp](misp) | An expansion module that tags `ip-src` and `ip-dst` attributes with the verdict, plus a `whatoblock` taxonomy |
| TheHive with Cortex | [cortex](cortex) | A Cortex analyzer for `ip` observables with verdict taxonomies and TheHive report templates |
| IntelOwl | [intelowl](intelowl) | An observable analyzer for `ip` that maps the verdict to the data model evaluation, with tags and related threats |
| OpenCTI | [opencti](opencti) | An internal enrichment connector that labels observables and keeps an indicator for malicious addresses |
| Splunk | [splunk](splunk) | `TA-whatoblock`, an app with the `whatoblock` search command |
| Elastic Security | [elastic](elastic) | A sync tool that keeps ECS threat indicators for the addresses in your events, and two indicator match rules |
| Wazuh | [wazuh](wazuh) | A custom integration that enriches alerts, or a CDB list built in batches, with rules by verdict (Wazuh 4.x) |
| Wazuh 5 | [wazuh5](wazuh5) | Findings by verdict for the source addresses of findings, from a decoder and Sigma rules, or Sigma rules with lists built in batches |
| Shuffle | [shuffle](shuffle) | A workflow that looks up the source address of a Wazuh alert and branches on the verdict |
| Graylog Open | [graylog](graylog) | A content pack with a lookup table and pipeline rules that add the verdict at ingest |
| OpenSearch Security Analytics | [opensearch](opensearch) | A tool that uploads one of your blocklist feeds as a threat intelligence source |
| SpiderFoot | [spiderfoot](spiderfoot) | A module that checks the addresses and netblocks a scan finds and reports malicious ones as `MALICIOUS_*` events |

Each directory stands on its own, with its own README, requirements and tests. Install only the ones you need.

## How every integration reads an answer

The API answers each address with a verdict. The integrations act on the verdict and never on the score:

- **malicious**: worth blocking or alerting on. The only verdict that becomes an indicator by default.
- **suspicious**: context for an analyst, valid while its `valid_until` lies ahead.
- **known_service**: a crawler, scanner project, resolver or other service we recognise. Never an indicator.
  Tools that can lower alerts use it to quiet them.
- **not_seen**: we have no evidence. Nothing is added.

A failed lookup is never read as a clean address. A refused, rate limited or failed request leaves the
address as it was and says it was not checked. Looking an address up again replaces our earlier verdict
instead of adding a second one.

## You need

An API key from your profile on [whatoblock.com](https://whatoblock.com/). Every address looked up counts
against your daily allowance, also when the answer is `not_seen`. Tools that enrich many addresses are better
served by an [API plan](https://whatoblock.com/pricing#api-plans).
Each integration also has a page on whatoblock.com, such as
[whatoblock.com/integrations/misp](https://whatoblock.com/integrations/misp), with the platform settings that
matter for it.

## Tests

Every integration with code has offline tests against recorded API answers. Shuffle and Graylog ship as exports that were run in our lab. See the Tests section of each README, or
the [workflow](.github/workflows/test.yml) that runs them all.

## Support

Open an issue in this repository for a problem with an integration. For questions about your account or the
API itself, use the support page in your whatoblock dashboard.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
