# whatoblock IP Intelligence for IntelOwl

An [IntelOwl](https://github.com/intelowlproject/IntelOwl) observable analyzer that looks up an `ip` observable in
the [whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api). IntelOwl shows the whole
answer as the analyzer report and turns the verdict into a data model with an evaluation.

The layout follows the IntelOwl repository, so each file goes to the same path there:

- `api_app/analyzers_manager/observable_analyzers/whatoblock.py`: the analyzer.
- `api_app/analyzers_manager/migrations/0212_analyzer_config_whatoblock.py`: the data migration that adds the
  Python module, the `Whatoblock` analyzer config and its secret `api_key_name`, as IntelOwl's `dumpplugin`
  command writes it. This one file is IntelOwl's template, so it keeps IntelOwl's banner and licence.
- `tests/api_app/analyzers_manager/unit_tests/observable_analyzers/test_whatoblock.py`: the unit test, with every
  call to the API mocked.

The same files are proposed for IntelOwl itself, the analyzer and the test with IntelOwl's banner in place of the Apache header.
Until they are part of a release, install them as below.

## Requirements

- IntelOwl from the `develop` branch after 6.8.0, which has migration `0211_analyzer_config_internetdata`. The
  migration depends on it. On another version, change the second entry of `dependencies` in the migration to the
  newest migration in your `api_app/analyzers_manager/migrations`.
- Tested with IntelOwl `develop` at commit `723ecc5c` (version string v6.8.0) in Docker, December 2026.
- A whatoblock API key. Any key from your profile works. A free account has 25 lookups a day.
- No new Python packages: the analyzer uses `requests` and Django, which IntelOwl already has.

## Install

1. Copy the three files to the same paths in your IntelOwl checkout.
2. Rebuild or restart IntelOwl so the containers have the new files, then run the migration, for example
   `docker exec -ti intelowl_uwsgi python3 manage.py migrate analyzers_manager`. In the test setup, where the
   source is mounted, restart the `intelowl_celery_worker_default` container after the migration.
3. In IntelOwl, open Plugins, Analyzers, find `Whatoblock` and set the secret `api_key_name` in its plugin config,
   for you or for your organization.
4. Press the health check button of the analyzer. It sends `HEAD /v1/ip/192.0.2.1` with your key, which checks the
   key and is never counted. "It is up and running" means the key works.

To remove it, run `python3 manage.py migrate analyzers_manager 0211_analyzer_config_internetdata` and delete the
three files.

## What each verdict becomes

| Verdict | Data model evaluation | Reliability |
| --- | --- | --- |
| `malicious` | malicious | the score divided by 10, so 7 to 10 |
| `suspicious` | none | |
| `known_service` | trusted | 7 |
| `not_seen` | no data model | |

A suspicious answer has some evidence, not enough to call the address malicious, and IntelOwl has no evaluation
for that, so the verdict stays in `additional_info`. A known service, such as a public resolver, a CDN or a
verified research scanner, is never evaluated malicious, also when its reasons list scanning. IntelOwl shows a
trusted evaluation with reliability 7 as clean. `not_seen` is no opinion, so it creates no data model.

The data model also gets:

- tags: `scanner` for the reasons `scanning`, `scanning_broad` and `known_scanner`, `anonymizer` for a Tor exit,
  a proxy or a VPN, `tor_exit_node` for a Tor exit and `malware` for `c2_server` and `c2_download`.
- the AS number and name, and the country when the answer has an ISO code.
- the evidence page as an external reference (IPv4 only).
- related threats: the C2 addresses it downloaded malware from and the SHA256 of the samples, so you can pivot on
  them.
- in `additional_info`: the verdict, score, reasons, earlier reasons, first and last seen, the hostname, and
  `valid_until` while it lies ahead.

## Limits and caveats

- Allowance: every job on a public address counts as one lookup, also when the answer is `not_seen`. The scan
  page's default scan mode reuses a job for the same observable from the last 24 hours, which saves lookups. Keep the
  analyzer out of playbooks that run on every address unless your plan covers it, and use an
  [API plan](https://whatoblock.com/pricing#api-plans) for regular enrichment.
- Failures: a wrong key, a used up allowance (`quota_exhausted`), a rate limit, an unavailable API, a redirect or
  an answer that is not the expected JSON ends the analyzer as failed with the reason. A failed analyzer never
  creates a data model, so an address that was not checked never reads as clean.
- Retries: a `rate_limited` answer, or a 503 with `Retry-After`, is tried again after `Retry-After` when that is 30
  seconds or less, at most three requests in all. Every attempt of a lookup carries the same fresh
  `Idempotency-Key`, so a retried lookup is never counted twice, and the next job gets a new one.
  `quota_exhausted` is never waited out, and a 5xx without `Retry-After` is not retried. A 429 is raised as an
  HTTP error, so IntelOwl pauses the analyzer for the organization when the key is set in the organization's
  config and a rate limit timeout is set there. With a personal key it does not pause.
- Wrong key: fix it before you run more jobs. Repeated refused keys can block the client address for a while, and
  that address may be shared by every IntelOwl worker behind the same NAT.
- Many addresses at once: IntelOwl runs one job per address, several at a time. The API lets a single lookup
  wait for its turn, and a short `rate_limited` answer is retried, but very large lists can still end some jobs
  as rate limited. Your plan also limits the addresses per hour, see the
  [API documentation](https://whatoblock.com/documentation/ip-lookup-api). Past it jobs fail with
  `429 rate_limited` until the hour has room again. Run them again later.
- Input: IntelOwl refuses most private, loopback, link local, multicast, reserved and documentation addresses
  before a job starts. The analyzer sends only globally routable addresses: it refuses a value that is not a
  single address, a network, a zone id and every address the API would answer itself as not globally routable,
  such as shared (CGNAT), benchmarking, IPv4 compatible and any IPv6 outside 2000::/3 apart from the NAT64
  prefix. IPv4 mapped, NAT64, 6to4 and Teredo addresses are judged and sent as the IPv4 address they hold, so a
  6to4 form of 10.0.0.1 is refused. IPv6 is sent in its short lower case form.
- Time: a lookup gets 25 seconds to answer and 90 seconds in all, bodies and retries included. The analyzer's
  soft time limit of 120 seconds is the final bound. It never follows a redirect and reads at most 2 MiB of an
  answer.
- TLP: the analyzer runs for observables up to TLP:AMBER, because the address is sent to the API.

## Troubleshooting

- `Whatoblock won't run: is disabled or not configured`: the secret `api_key_name` is not set for you or your
  organization.
- `whatoblock answered HTTP 401 unauthorized`: the key is wrong or was deleted.
- `whatoblock answered HTTP 429 quota_exhausted`: the allowance is used up. The message says when it resets.
- `whatoblock not reachable or its answer broke off (SSLError)`: a proxy on the way inspects TLS. Add its CA
  certificate to the IntelOwl containers.
- `... is not a globally routable address: nothing was sent`: there is nothing to look up for it.

## Tests

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r tests/requirements.txt
pytest
ruff check . && ruff format --check .
```

Here the test runs with small stand ins for the IntelOwl modules it imports, see `tests/conftest.py`. Inside
IntelOwl it runs with `python manage.py test tests.api_app.analyzers_manager.unit_tests.observable_analyzers.test_whatoblock`
and also checks the migrated analyzer config. The answers in the test are recorded from the API in December 2026,
with documentation addresses in place of the real ones. The mocked requests go to a public resolver address,
because documentation addresses are never sent.

## License

Apache License 2.0, see [LICENSE](../LICENSE), except the migration, which follows IntelOwl's AGPL 3.0 like the
rest of IntelOwl. The copy proposed for IntelOwl is licensed under IntelOwl's AGPL 3.0.
