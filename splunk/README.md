# TA-whatoblock: whatoblock IP Intelligence App

A Splunk app with two search commands. `whatoblock` adds the
[whatoblock IP Intelligence](https://whatoblock.com/documentation/ip-lookup-api) verdict of the
address in a field to each event, and `whatoblockcheck` tests the stored API key:

```
index=fw | stats count by src_ip | whatoblock field=src_ip
```

Install, configuration, fields, limits and troubleshooting are in the README that ships inside the
package: [TA-whatoblock/README.md](TA-whatoblock/README.md). It needs Splunk Enterprise 10.2,
10.4 or 10.6 (Python 3.13).

## Build

`build.sh` copies the app, `LICENSE` and `NOTICE` into `build/`, puts the Splunk Enterprise SDK
for Python (splunklib 3.0.2) into `bin/lib` as Splunk recommends for apps, keeps only the SDK
modules the commands use and the header of its metadata, removes compiled Python and hidden files,
and writes `dist/TA-whatoblock-<version>.tar.gz`. The version comes from `default/app.conf`, the
only place it is kept. It needs Python with pip,
access to PyPI and GNU tar:

```sh
./build.sh
```

## Development

The tests need Python 3.13, like the commands.

```sh
python3.13 -m venv .venv && . .venv/bin/activate
pip install -r tests/requirements.txt ruff splunk-appinspect
pytest tests
ruff check . && ruff format --check .
./build.sh
splunk-appinspect inspect dist/TA-whatoblock-1.1.0.tar.gz --mode precert --included-tags cloud
```

The tests run offline and drive the commands through the Splunk chunked protocol. The fixtures in
`tests/fixtures/` are answers the API gave on 17 December 2026, with every address, network
name, AS number and host name replaced by documentation values (RFC 5737, RFC 3849, RFC 5398,
`.example`). The tests treat 198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32 as public
addresses, the app itself answers them as documentation addresses.

splunk-appinspect 4.4.1 reports no failures, with and without the cloud tag. Its warnings concern
the bundled SDK (its version, and a `subprocess` call in a module the commands do not use), a
general note on Python files, telemetry on SplunkJS (used by the setup page) and, outside the
cloud tag, `check_for_updates`, which stays on for a Splunkbase app.
