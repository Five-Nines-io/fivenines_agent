"""Whether an address the server sent may be checked from this machine.

One question, one answer: address_refusal(value) is None when the value is a
host name or an IP address the agent may talk to, else a short reason. It
knows nothing of what will be sent there.

Private, loopback and IPv4 link-local addresses are allowed: reaching them is
why a check runs from an agent. Refused: what is not one machine (unspecified,
multicast, 255.255.255.255), an IPv6 link-local address (it means nothing
without a zone, which is not supported), an IPv4 address written inside an
IPv6 one (it would carry a refused address past this check), and anything that
is neither an IP address nor a host name: a leading '-', a port, brackets, a
network, spaces, shell characters.

A name is judged again once resolved, by the address it gave.
"""

import ipaddress
import re

# RFC 1123, the server's own rule (NetworkDevice.parse_poll_address).
HOSTNAME_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME = re.compile(
    r"(?=.{1,253}\Z)" + HOSTNAME_LABEL + r"(?:\." + HOSTNAME_LABEL + r")*"
)
_BROADCAST = ipaddress.IPv4Address("255.255.255.255")


def is_hostname(value):
    """Whether `value` (a str) is a host name. Its last label is never all
    digits: that is a mistyped IPv4 address (10.0.0.256), not a name."""
    return bool(_HOSTNAME.fullmatch(value)) and not value.rsplit(".", 1)[-1].isdigit()


def ip_literal(value):
    """The ipaddress object `value` spells, or None (a name, or not a str:
    ip_address() reads an int as an address)."""
    if not isinstance(value, str):
        return None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def address_refusal(value):
    """None when `value` may be checked, else why not (never quoting it)."""
    address = ip_literal(value)
    if address is None:
        if isinstance(value, str) and is_hostname(value):
            return None
        return "not a host name or an IP address"
    # First: some Python versions judge the IPv4 address inside, some do not.
    if address.version == 6 and address.ipv4_mapped is not None:
        return "an IPv4 address inside an IPv6 one"
    if address.is_unspecified:
        return "the unspecified address"
    if address.is_multicast:
        return "a multicast address"
    if address == _BROADCAST:
        return "the broadcast address"
    if address.version == 6:
        if address.is_link_local or address.scope_id is not None:
            return "an IPv6 link-local address"
    return None
