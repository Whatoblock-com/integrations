import pytest

from whatoblock_elastic.addresses import canonical, is_local, is_public, split


@pytest.mark.parametrize(
    "value, address",
    [
        ("192.0.2.1", "192.0.2.1"),
        ("2001:DB8:0:0::1", "2001:db8::1"),
        ("::ffff:198.51.100.7", "198.51.100.7"),
        ("::FFFF:c633:6407", "198.51.100.7"),
        # NAT64, 6to4 and Teredo carry an IPv4 address: the API looks that one up.
        ("64:ff9b::c633:6407", "198.51.100.7"),
        ("2002:c633:6407::1", "198.51.100.7"),
        ("2001:0:4136:e378:8000:63bf:39cc:9bf8", "198.51.100.7"),
        # IPv4 compatible and local use NAT64 stay IPv6.
        ("::198.51.100.7", "::c633:6407"),
        ("64:ff9b:1::c633:6407", "64:ff9b:1::c633:6407"),
        ("fe80::1%eth0", None),
        ("198.51.100.0/24", None),
        ("198.51.100.7:443", None),
        ("198.051.100.7", None),
        (" 198.51.100.7", None),
        ("", None),
        ("a" * 50, None),
        (None, None),
        (["198.51.100.7"], None),
        (3325256711, None),
    ],
)
def test_canonical(value, address):
    assert canonical(value) == address


# Each block of the API's routable rules, both ways.
NOT_ROUTABLE = [
    "0.0.0.0",
    "0.1.2.3",
    "10.1.2.3",
    "100.64.1.2",
    "127.0.0.2",
    "169.254.1.2",
    "172.16.1.2",
    "192.0.0.1",
    "192.0.0.8",
    "192.0.0.170",
    "192.0.2.7",
    "192.168.1.2",
    "198.18.0.7",
    "198.51.100.7",
    "203.0.113.7",
    "224.0.0.1",
    "239.255.255.250",
    "240.0.0.7",
    "255.255.255.255",
    "::",
    "::1",
    "::10.0.0.1",
    "::a00:1",
    "::c633:6407",
    "64:ff9b:1::1",
    "100::1",
    "100:0:0:1::1",
    "5f00::1",
    "fc00::1",
    "fd00::7",
    "fe80::7",
    "fec0::1",
    "ff02::1",
    "ff0e::1",
    "4000::1",
    "2001:2::7",
    "2001:10::1",
    "2001:100::1",
    "2001:1::4",
    "2001:db8::7",
    "3fff::7",
    # IPv4 inside IPv4 mapped, NAT64, 6to4 and Teredo.
    "::ffff:10.0.0.1",
    "64:ff9b::a00:1",
    "64:ff9b::7f00:1",
    "64:ff9b::c000:201",
    "2002:a00:1::1",
    "2002:7f00:1::1",
    "2002:c000:207::",
    "2002:c633:6401::1",
    "2001:0:4136:e378:8000:63bf:f5ff:fffe",
    "2001::1",
]
ROUTABLE = [
    "192.0.0.9",
    "192.0.0.10",
    "192.88.99.1",
    "192.31.196.1",
    "2000::1",
    "2001:1::1",
    "2001:1::2",
    "2001:1::3",
    "2001:3::1",
    "2001:4:112::1",
    "2001:20::1",
    "2001:30::1",
    "3ffe::1",
    "64:ff9b::c000:9",
    "2002:c000:9::1",
    "2001:0:4136:e378:8000:63bf:3fff:fff5",
]


@pytest.mark.real_rules
@pytest.mark.parametrize("value", NOT_ROUTABLE)
def test_not_routable_addresses_are_never_looked_up(value):
    assert is_local(canonical(value))
    assert not is_public(value)


@pytest.mark.real_rules
@pytest.mark.parametrize("value", ROUTABLE)
def test_routable_addresses_are_looked_up(value):
    assert not is_local(canonical(value))
    assert is_public(value)


@pytest.mark.real_rules
def test_split():
    public, invalid, local = split(
        ["192.0.0.9", "64:ff9b::c000:9", "10.0.0.1", "::ffff:10.0.0.1", "x", None, "ff02::1"]
    )
    assert public == ["192.0.0.9"]
    assert invalid == ["x", "None"]
    assert local == 2
