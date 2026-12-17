import os
import sys
import traceback

import yaml
from pycti import OpenCTIConnectorHelper, get_config_variable

from whatoblock import __version__
from whatoblock.client import DEFAULT_BASE_URL, WhatoblockClient
from whatoblock.connector import WhatoblockConnector


def load_config():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.yml")
    config = {}
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            config = yaml.safe_load(f) or {}
    connector = config.setdefault("connector", {})
    # pycti stops with "None is not a valid ConnectorType" when the type is missing.
    connector.setdefault("type", "INTERNAL_ENRICHMENT")
    connector.setdefault("name", "whatoblock IP Intelligence")
    connector.setdefault("scope", "IPv4-Addr,IPv6-Addr")
    return config


def main():
    config = load_config()
    helper = OpenCTIConnectorHelper(config, playbook_compatible=True)
    api_key = get_config_variable("WHATOBLOCK_API_KEY", ["whatoblock", "api_key"], config)
    if not api_key:
        raise ValueError("WHATOBLOCK_API_KEY is required")
    client = WhatoblockClient(
        api_key=api_key,
        base_url=get_config_variable(
            "WHATOBLOCK_API_BASE_URL",
            ["whatoblock", "api_base_url"],
            config,
            default=DEFAULT_BASE_URL,
        ),
        user_agent=f"whatoblock-opencti/{__version__}",
    )
    connector = WhatoblockConnector(
        helper,
        client,
        max_tlp=get_config_variable(
            "CONNECTOR_MAX_TLP", ["connector", "max_tlp"], config, default="TLP:AMBER"
        ),
        suspicious_indicators=get_config_variable(
            "WHATOBLOCK_SUSPICIOUS_INDICATORS",
            ["whatoblock", "suspicious_indicators"],
            config,
            default=False,
        ),
    )
    connector.start()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
