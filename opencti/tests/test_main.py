import main


def test_defaults_make_an_enrichment_connector_for_ip_addresses():
    connector = main.load_config()["connector"]
    assert connector["type"] == "INTERNAL_ENRICHMENT"
    assert connector["scope"] == "IPv4-Addr,IPv6-Addr"
    assert "auto" not in connector
