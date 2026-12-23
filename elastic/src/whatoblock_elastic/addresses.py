"""Which addresses the API looks up, by the API's own rules."""

import ipaddress

# The API's test of a globally routable address, block by block: the IANA special purpose
# registries ("Globally Reachable: False"), multicast, and for IPv6 everything outside global
# unicast 2000::/3. The most specific block decides. The API answers an address that is not
# globally routable with not_globally_routable without looking it up, but still charges it to the
# hourly address limit, so such an address is never sent. Teredo 2001::/32 and 6to4 2002::/16 stay
# routable as blocks: the API judges the IPv4 address inside them (see canonical()).
SPECIAL_IPV4 = (
    ("0.0.0.0/8", False),
    ("10.0.0.0/8", False),
    ("100.64.0.0/10", False),
    ("127.0.0.0/8", False),
    ("169.254.0.0/16", False),
    ("172.16.0.0/12", False),
    ("192.0.0.0/24", False),
    ("192.0.0.9/32", True),
    ("192.0.0.10/32", True),
    ("192.0.2.0/24", False),
    ("192.168.0.0/16", False),
    ("198.18.0.0/15", False),
    ("198.51.100.0/24", False),
    ("203.0.113.0/24", False),
    ("224.0.0.0/4", False),
    ("240.0.0.0/4", False),
    ("255.255.255.255/32", False),
)
SPECIAL_IPV6 = (
    ("::/0", False),
    ("64:ff9b::/96", True),
    ("2000::/3", True),
    ("2001::/23", False),
    ("2001::/32", True),
    ("2001:1::1/128", True),
    ("2001:1::2/128", True),
    ("2001:1::3/128", True),
    ("2001:2::/48", False),
    ("2001:3::/32", True),
    ("2001:4:112::/48", True),
    ("2001:10::/28", False),
    ("2001:20::/28", True),
    ("2001:30::/28", True),
    ("2001:db8::/32", False),
    ("3fff::/20", False),
)
# The longest address text the API accepts.
MAX_INPUT = 45


def rules(table):
    """The blocks of a table as (network, routable), most specific first."""
    blocks = [(ipaddress.ip_network(cidr), routable) for cidr, routable in table]
    return sorted(blocks, key=lambda block: block[0].prefixlen, reverse=True)


RULES = {4: rules(SPECIAL_IPV4), 6: rules(SPECIAL_IPV6)}
NAT64 = ipaddress.ip_network("64:ff9b::/96")
SIX_TO_FOUR = ipaddress.ip_network("2002::/16")
TEREDO = ipaddress.ip_network("2001::/32")


def canonical(value):
    """The address in value as the API looks it up, or None when value is not one address.

    IPv6 is lower case and compressed. An IPv6 address that carries an IPv4 address is that IPv4
    address, as the API answers it: IPv4 mapped ::ffff:0:0/96, NAT64 64:ff9b::/96, 6to4 2002::/16
    and Teredo 2001::/32. A zone id (fe80::1%eth0), a network or a port is not an address.
    """
    if not isinstance(value, str) or len(value) > MAX_INPUT or "%" in value or "/" in value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.version == 6:
        address = _embedded_ipv4(address) or address
    return str(address)


def _embedded_ipv4(address):
    if address.ipv4_mapped:
        return address.ipv4_mapped
    if address in NAT64:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if address in SIX_TO_FOUR:
        return address.sixtofour
    if address in TEREDO:
        return address.teredo[1]
    return None


def is_local(address):
    """Whether a canonical address is not globally routable, so it is never looked up."""
    ip = ipaddress.ip_address(address)
    for network, routable in RULES[ip.version]:
        if ip in network:
            return not routable
    return False


def is_public(value):
    """Whether value is one address that the API looks up."""
    address = canonical(value)
    return address is not None and not is_local(address)


def split(values):
    """Sort values into what to look up and what not.

    Returns the canonical, globally routable addresses without repeats, in their first order, the
    values that are not one address, and the number of distinct addresses that are not globally
    routable.
    """
    public, invalid, local = {}, [], set()
    for value in values:
        address = canonical(value)
        if address is None:
            invalid.append(value if isinstance(value, str) else repr(value))
        elif is_local(address):
            local.add(address)
        else:
            public.setdefault(address, None)
    return list(public), invalid, len(local)
