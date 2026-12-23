"""address_refusal: which addresses the agent agrees to check (#494)."""

import pytest

from fivenines_agent.check_address import address_refusal, ip_literal, is_hostname


@pytest.mark.parametrize(
    "value",
    [
        "172.16.10.40",
        "10.0.0.1",
        "127.0.0.1",
        "169.254.1.1",  # IPv4 link-local is allowed, IPv6's needs a zone
        "8.8.8.8",
        "::1",
        "fd00:10::40",
        "2001:db8::1",
        "printer.lan",
        "localhost",
        "a",
        "1and1.com",
        "3com",
        "x" * 63 + ".lan",
    ],
)
def test_allowed(value):
    assert address_refusal(value) is None


@pytest.mark.parametrize(
    "value, reason",
    [
        ("0.0.0.0", "the unspecified address"),
        ("::", "the unspecified address"),
        ("224.0.0.1", "a multicast address"),
        ("ff02::1", "a multicast address"),
        ("255.255.255.255", "the broadcast address"),
        ("fe80::1", "an IPv6 link-local address"),
        ("fe80::1%eth0", "an IPv6 link-local address"),
        ("2001:db8::1%eth0", "an IPv6 link-local address"),
        # What a refused IPv4 address would hide behind.
        ("::ffff:0.0.0.0", "an IPv4 address inside an IPv6 one"),
        ("::ffff:10.0.0.1", "an IPv4 address inside an IPv6 one"),
    ],
)
def test_refused_addresses(value, reason):
    assert address_refusal(value) == reason


@pytest.mark.parametrize(
    "value",
    [
        None,
        7,
        2130706433,  # ip_address() would read it as 127.0.0.1
        b"\x7f\x00\x00\x01",
        ["10.0.0.1"],
        "",
        " ",
        "-f",
        "-c1.lan",
        "10.0.0.1; reboot",
        "$(reboot)",
        "10.0.0.0/24",
        "10.0.0.256",
        "10.0.0",
        "[fd00:10::40]",
        "10.0.0.1:80",
        "printer.lan:80",
        "http://printer.lan",
        "printer.lan\n",
        "printer..lan",
        ".lan",
        "lan.",
        "bad-.lan",
        "x" * 64 + ".lan",
        "a." * 127 + "ab",
        "caf\u00e9.lan",
    ],
)
def test_refused_text_is_never_quoted(value):
    assert address_refusal(value) == "not a host name or an IP address"


def test_ip_literal_reads_text_only():
    assert ip_literal("::1").version == 6
    assert ip_literal(1) is None
    assert ip_literal("lan") is None


def test_a_host_name_never_ends_with_a_number():
    assert is_hostname("10.lan")
    assert not is_hostname("lan.10")
