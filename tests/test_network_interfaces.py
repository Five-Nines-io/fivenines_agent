"""Tests for network_interfaces.py - the machine's interfaces and addresses."""

import errno
import json
import os
import re
import socket
import struct
import sys
import threading
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import patch

import psutil
import pytest

from fivenines_agent import network_interfaces as nics
from fivenines_agent.collectors import collect_metrics

_FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "network_interfaces_contract_payload.json"
)
_FAMILIES = {
    "ipv4": socket.AF_INET,
    "ipv6": socket.AF_INET6,
    "mac": psutil.AF_LINK,
}
_V4 = ["ipv4", "192.0.2.10", "255.255.255.0"]


def _load_fixture():
    with open(_FIXTURE_PATH) as f:
        return json.load(f)


@pytest.fixture(autouse=True)
def _first_round():
    nics._next_read = 0.0
    nics._stalled_worker = None
    nics._no_sysfs_said = False
    yield
    nics._next_read = 0.0
    nics._stalled_worker = None
    nics._no_sysfs_said = False


def _snics(addresses):
    return {
        name: [
            SimpleNamespace(family=_FAMILIES[family], address=address, netmask=mask)
            for family, address, mask in found
        ]
        for name, found in addresses.items()
    }


def _link(index, dirs=(), links=None, **attrs):
    """An interface that is up, a card's type, with no kind named."""
    values = {
        "uevent": "",
        "type": "1",
        "ifindex": str(index),
        "iflink": str(index),
        "flags": "0x1003",
        "operstate": "up",
        "address": "0a:00:00:00:00:01",
        "mtu": "1500",
    }
    values.update(attrs)
    return {"attrs": values, "dirs": list(dirs), "links": links or {}}


def _card(index, **kwargs):
    return _link(index, dirs=["device"], **kwargs)


def _build_sys(root, model):
    """/sys/class/net/<name> is a symbolic link to the interface's directory."""
    net = root / "class"
    net.mkdir()
    (root / "devices").mkdir()
    for name, spec in model.items():
        device = root / "devices" / name
        device.mkdir()
        for attr, value in spec["attrs"].items():
            if value is not None:
                (device / attr).write_text(value + "\n")
        for entry in spec["dirs"]:
            (device / entry).mkdir()
        for link, target in spec["links"].items():
            os.symlink(os.path.join(os.pardir, target), device / link)
        os.symlink(os.path.join(os.pardir, "devices", name), net / name)
    return net


def _send_linux(
    root, model, addresses=None, routes=None, vlan_ids=None, kernel_kind=None
):
    """What a round sends on a Linux machine made of *model*."""
    routes = routes or {}
    by_family = {_FAMILIES[name]: index for name, index in routes.items()}
    net = _build_sys(root, model)
    with ExitStack() as stack:
        for target, value in (
            ("network.SYS_CLASS_NET", str(net)),
            ("network_interfaces.os_family", lambda: "linux"),
            (
                "network_interfaces.psutil.net_if_addrs",
                lambda: _snics(addresses or {}),
            ),
            (
                "network_interfaces._outgoing_index",
                lambda family, address: by_family.get(family),
            ),
            ("network_interfaces._vlan_id", lambda name: (vlan_ids or {}).get(name)),
            ("network_interfaces._kernel_kind", kernel_kind or (lambda index: None)),
        ):
            stack.enter_context(patch(f"fivenines_agent.{target}", value))
        return _round()


def _send_other(stats, addresses, sources, family="windows"):
    """*sources* is the address of each family, or the question itself."""
    ask = sources
    if isinstance(sources, dict):
        by_family = {_FAMILIES[name]: address for name, address in sources.items()}
        ask = lambda family, address: by_family.get(family)  # noqa: E731  # diff-guard-ok: one line stands for the question

    stats = {
        name: SimpleNamespace(**{"flags": "", **values})
        for name, values in stats.items()
    }
    with ExitStack() as stack:
        for target, value in (
            ("os_family", lambda: family),
            ("psutil.net_if_addrs", lambda: _snics(addresses)),
            ("psutil.net_if_stats", lambda: stats),
            ("_outgoing_address", ask),
        ):
            stack.enter_context(
                patch(f"fivenines_agent.network_interfaces.{target}", value)
            )
        return _round()


def _round():
    data = {}
    collect_metrics({"network_interfaces": True}, data)
    return data


def _rows(data):
    return {row["name"]: row for row in data["network_interfaces"]["interfaces"]}


# --- cross-repo contract (fivenines-server, issue #4569) ------------------


@pytest.mark.parametrize("name", sorted(_load_fixture()["scenarios"]))
def test_contract_fixture_round_trip(name, tmp_path):
    """SHARED FIXTURE: each scenario, played through the dispatcher, sends
    exactly its payload. The server holds the same file, byte for byte."""
    scenario = _load_fixture()["scenarios"][name]
    if scenario["platform"] == "linux":
        data = _send_linux(
            tmp_path,
            scenario["sysfs"],
            scenario["addresses"],
            scenario["routes"],
            scenario["vlan_ids"],
        )
    else:
        data = _send_other(
            scenario["stats"], scenario["addresses"], scenario["sources"]
        )
    assert data == scenario["payload"]


def test_contract_holds_its_own_vocabulary():
    fixture = _load_fixture()
    contract = fixture["contract"]
    types, states = set(), set()
    for scenario in fixture["scenarios"].values():
        for row in scenario["payload"]["network_interfaces"]["interfaces"]:
            types.add(row["type"])
            states.add(row["state"])
    assert types == {*contract["type"], None}
    assert states == set(contract["state"])


# --- when it reads --------------------------------------------------------


def test_reads_once_a_minute_and_leaves_the_key_out_in_between():
    clock = [1000.0]
    with patch.object(nics.time, "monotonic", lambda: clock[0]), patch.object(
        nics, "_read", return_value={"interfaces": ["x"]}
    ) as read:
        sent = {"network_interfaces": {"interfaces": ["x"]}}
        assert _round() == sent
        clock[0] += 30
        assert _round() == {}
        assert read.call_count == 1
        # The next round of an agent at 60s, a little early.
        clock[0] += 29.9
        assert _round() == sent
        assert read.call_count == 2


def test_a_failed_read_is_null_and_is_not_tried_again_at_once():
    with patch.object(nics, "_read", side_effect=OSError("no /sys")) as read:
        assert _round() == {"network_interfaces": None}
        assert _round() == {}
        assert read.call_count == 1


def test_no_interface_at_all_is_a_failed_read(tmp_path):
    assert _send_linux(tmp_path, {}) == {"network_interfaces": None}


def test_a_read_that_blocks_never_holds_the_round_nor_starts_a_second():
    release = threading.Event()
    with patch.object(nics, "READ_TIMEOUT", 0.05), patch.object(
        nics, "_read", side_effect=lambda: release.wait(10) and {"interfaces": []}
    ) as read:
        assert _round() == {"network_interfaces": None}
        worker = nics._stalled_worker
        nics._next_read = 0.0
        assert _round() == {"network_interfaces": None}
        assert read.call_count == 1
        release.set()
        worker.join(10)
        nics._next_read = 0.0
        assert _round() == {"network_interfaces": {"interfaces": []}}


def test_a_dict_for_the_key_is_not_splatted():
    data = {}
    with patch.object(nics, "_read", return_value={"interfaces": []}):
        collect_metrics({"network_interfaces": {"later": 1}}, data)
    assert data == {"network_interfaces": {"interfaces": []}}


# --- what is the machine's own --------------------------------------------


def test_open_vswitch(tmp_path):
    """The kernel does not say that vmbr0 is a bridge there, nor which one a
    card is a port of; a VM's tap is still a guest's, and what Open vSwitch
    keeps for itself, off, is not sent."""
    ovs = {"master": "ovs-system"}
    data = _send_linux(
        tmp_path,
        {
            "eno1": _card(2, links=ovs),
            "ovs-system": _link(
                3, flags="0x1002", operstate="down", links={"lower_eno1": "eno1"}
            ),
            "vmbr0": _link(4, operstate="unknown", links=ovs),
            "tap100i0": _link(5, dirs=["tun_flags"], links=ovs),
        },
        {"vmbr0": [_V4]},
        {"ipv4": 4},
    )
    rows = _rows(data)
    assert list(rows) == ["vmbr0", "eno1"]
    assert (rows["vmbr0"]["type"], rows["vmbr0"]["state"]) == ("virtual", "up")
    assert rows["eno1"]["member_of"] is None
    assert data["network_interfaces"]["guests_left_out"] == 1


def _guests(root, link, name="x0", addresses=None, routes=None, others=None):
    """(sent, guests_left_out) for one interface beside the machine's card."""
    model = {"eth0": _card(1000), name: link, **(others or {})}
    data = _send_linux(root, model, addresses, routes)
    return name in _rows(data), data["network_interfaces"]["guests_left_out"]


def test_a_veth_without_an_address_is_a_guests_whatever_its_name(tmp_path):
    assert _guests(tmp_path, _link(3, iflink="9")) == (False, 1)


def test_a_veth_with_an_address_and_an_ordinary_name_is_sent(tmp_path):
    link = _link(3, iflink="9")
    assert _guests(tmp_path, link, addresses={"x0": [_V4]}) == (True, 0)


@pytest.mark.parametrize("name", ["veth1", "cali1", "lxc1", "eni1", "gke1", "ve-web"])
def test_an_engines_name_is_a_guests_even_with_an_address(tmp_path, name):
    link = _link(3, iflink="9")
    assert _guests(tmp_path, link, name, {name: [_V4]}) == (False, 1)


def test_an_engines_name_tells_a_veth_whose_two_ends_have_one_index(tmp_path):
    assert _guests(tmp_path, _link(3), "veth1") == (False, 1)


@pytest.mark.parametrize(
    "kind, sent",
    [("dummy", True), ("", True), ("veth", False), ("netkit", False), (None, False)],
)
def test_an_engines_name_decides_for_a_pair_only(tmp_path, kind, sent):
    """Value: protects=the addresses of an interface of the machine's own called ve-backup, and the count of a container's veth whose two ends have one index; fails_when=the name alone decides for an interface that has an address; survives=the prefix, and a kernel that does not answer"""
    model = {"eth0": _card(1000), "ve-backup": _link(3)}
    addresses = {"ve-backup": [_V4]}
    data = _send_linux(tmp_path, model, addresses, kernel_kind={3: kind}.get)
    assert ("ve-backup" in _rows(data)) is sent
    assert data["network_interfaces"]["guests_left_out"] == (0 if sent else 1)


def test_an_engines_name_says_nothing_of_a_card(tmp_path):
    assert _guests(tmp_path, _card(3), "eni1") == (True, 0)


def test_what_carries_the_default_route_is_never_a_guests(tmp_path):
    link = _link(3, iflink="9")
    assert _guests(tmp_path, link, "veth1", {"veth1": [_V4]}, {"ipv4": 3}) == (True, 0)


def test_a_macvlan_is_no_veth(tmp_path):
    link = _link(3, iflink="1000", links={"lower_eth0": "eth0"})
    assert _guests(tmp_path, link) == (True, 0)


def test_an_engines_name_does_not_make_a_guest_of_a_macvlan(tmp_path):
    link = _link(3, iflink="1000", links={"lower_eth0": "eth0"})
    addresses = {"eni-shim": [_V4]}
    assert _guests(tmp_path, link, "eni-shim", addresses) == (True, 0)


@pytest.mark.parametrize("iflink", ["1000", "0"], ids=["bound to a card", "not bound"])
@pytest.mark.parametrize("kind", ["gretap", "ip6gretap", "erspan", "ip6erspan"])
def test_a_tunnel_that_looks_like_a_veth_is_told_by_the_kernel(tmp_path, kind, iflink):
    model = {"eth0": _card(1000), "x0": _link(3, iflink=iflink)}
    data = _send_linux(tmp_path, model, kernel_kind={3: kind}.get)
    assert _rows(data)["x0"]["type"] == "tunnel"
    assert data["network_interfaces"]["guests_left_out"] == 0


@pytest.mark.parametrize("kind", ["veth", None], ids=["veth", "no answer"])
def test_a_veth_is_judged_as_before_whatever_the_kernel_answers(tmp_path, kind):
    model = {
        "eth0": _card(1000),
        "x0": _link(3, iflink="9"),
        "x1": _link(4, iflink="0"),
    }
    data = _send_linux(tmp_path, model, kernel_kind=lambda index: kind)
    rows = _rows(data)
    assert list(rows) == ["eth0", "x1"]
    assert rows["x1"]["type"] == "virtual"
    assert data["network_interfaces"]["guests_left_out"] == 1


def test_the_kernel_is_asked_only_what_nothing_else_tells(tmp_path):
    asked = []
    lower = {"lower_eth0": "eth0"}
    model = {
        "eth0": _card(2, iflink="9"),
        "veth1": _link(3, iflink="9"),
        "macvlan0": _link(4, iflink="2", links=lower),
        "dummy0": _link(5),
        "tunl1": _link(6, iflink="0", type="768"),
        "odd": _link(7, iflink="9", type="824"),
        "x0": _link(8, iflink="9"),
        "gone": _link(9, iflink="2", ifindex=None),
    }
    _send_linux(tmp_path, model, kernel_kind=asked.append)
    assert asked == [8]


@pytest.mark.parametrize("type_", ["512", "768", "769", "776", "778", "823", "65534"])
def test_a_tunnel_is_told_by_its_type(tmp_path, type_):
    rows = _rows(_send_linux(tmp_path, {"x0": _link(3, type=type_)}))
    assert rows["x0"]["type"] == "tunnel"


@pytest.mark.parametrize("devtype", ["vxlan", "geneve"])
def test_a_tunnel_is_told_by_its_devtype(tmp_path, devtype):
    link = _link(3, uevent=f"DEVTYPE={devtype}")
    assert _rows(_send_linux(tmp_path, {"x0": link}))["x0"]["type"] == "tunnel"


@pytest.mark.parametrize(
    "link, speed",
    [
        (_link(3, dirs=["tun_flags"], speed="10"), None),
        (_link(3, iflink="9", speed="10000"), None),
        (_link(3, speed="2000"), 2 * 10**9),
        (_link(3, iflink="9", links={"lower_x": "x"}, speed="1000"), 10**9),
        (_link(3, dirs=["bridge"], speed="10000"), 10**10),
        (_link(3, dirs=["bonding"], speed="2000"), 2 * 10**9),
        (_link(3, iflink="9", uevent="DEVTYPE=vlan", speed="1000"), 10**9),
        (_card(3, speed="1000"), 10**9),
    ],
    ids=["tun", "veth", "team", "macvlan", "bridge", "bond", "vlan", "card"],
)
def test_the_speed_a_tunnel_or_a_veth_makes_up_is_not_sent(tmp_path, link, speed):
    data = _send_linux(tmp_path, {"x0": link}, {"x0": [_V4]})
    assert _rows(data)["x0"]["speed_bps"] == speed


@pytest.mark.parametrize(
    "bus, expected",
    [("xen-backend", (False, 1)), ("xen", (True, 0)), ("pci", (True, 0))],
    ids=["a VM's card in dom0", "a VM's own card", "a card"],
)
def test_the_cards_xen_gives_to_its_vms_are_guests(tmp_path, bus, expected):
    link = _card(3, links={"device/subsystem": bus, "master": "xenbr0"})
    assert _guests(tmp_path, link, "vif1.0") == expected


def test_a_macvtap_is_a_vms(tmp_path):
    link = _link(3, iflink="1000", dirs=["macvtap"], links={"lower_eth0": "eth0"})
    assert _guests(tmp_path, link) == (False, 1)


@pytest.mark.parametrize(
    "dirs, state, expected",
    [
        (["bridge"], {}, (False, 1)),
        (["bridge"], {"flags": "0x1002", "operstate": "down"}, (False, 0)),
        ([], {}, (True, 0)),
    ],
    ids=["a VM's", "virbr0-nic, off", "in a VRF"],
)
def test_a_tap_is_a_guests_where_a_vm_can_be(tmp_path, dirs, state, expected):
    tap = _link(3, dirs=["tun_flags"], links={"master": "up0"}, **state)
    others = {"up0": _link(4, dirs=dirs)}
    assert _guests(tmp_path, tap, others=others) == expected


def test_a_tap_plugged_into_nothing_is_the_machines_tunnel(tmp_path):
    link = _link(3, dirs=["tun_flags"])
    data = _send_linux(tmp_path, {"tap0": link}, {"tap0": [_V4]})
    assert _rows(data)["tap0"]["type"] == "tunnel"


def test_member_of_a_vrf_is_member_of_nothing(tmp_path):
    data = _send_linux(
        tmp_path, {"eth0": _card(2, links={"master": "mgmt"}), "mgmt": _link(3)}
    )
    assert _rows(data)["eth0"]["member_of"] is None


@pytest.mark.parametrize(
    "link",
    [
        _link(3, flags="0x1002"),
        _link(3, flags="0x80", type="768"),
        _link(3, flags="0x1402", dirs=["bonding"]),
    ],
    ids=["dummy0", "tunl0", "bond0"],
)
def test_what_a_module_leaves_is_neither_sent_nor_counted(tmp_path, link):
    assert _guests(tmp_path, link) == (False, 0)


@pytest.mark.parametrize(
    "link",
    [
        _link(3, flags="0x1002", dirs=["bridge"]),
        _link(3, flags="0x1002", uevent="DEVTYPE=vlan"),
        _link(3, flags="0x1402", dirs=["bonding"], links={"lower_eth0": "eth0"}),
    ],
    ids=["bridge", "vlan", "bond"],
)
def test_what_a_person_made_is_sent_when_it_is_off(tmp_path, link):
    assert _guests(tmp_path, link) == (True, 0)


def test_the_loopback_is_sent_with_the_address_it_was_given(tmp_path):
    lo = _link(1, type="772", flags="0x9", operstate="unknown")
    lo["attrs"]["address"] = "00:00:00:00:00:00"
    data = _send_linux(
        tmp_path,
        {"lo": lo},
        {"lo": [["ipv4", "127.0.0.1", "255.0.0.0"], _V4]},
    )
    row = _rows(data)["lo"]
    assert (row["addresses"], row["mac"], row["state"]) == (
        ["192.0.2.10/24"],
        None,
        "up",
    )


# --- an interface that goes away, or says little --------------------------


def test_what_is_no_interface_or_just_went_away_is_skipped(tmp_path):
    model = {"eth0": _card(2), "gone": _link(3, ifindex=None)}
    net = tmp_path / "class"
    real_listdir = os.listdir

    def listdir(path):
        if path == str(net):
            (net / "bonding_masters").write_text("bond0\n")
            return [*real_listdir(path), "bonding_masters", "vanished"]
        return real_listdir(path)

    with patch.object(nics.os, "listdir", listdir):
        data = _send_linux(tmp_path, model)
    assert list(_rows(data)) == ["eth0"]
    assert data["network_interfaces"]["guests_left_out"] == 0


def test_a_machine_without_sysfs_is_null_and_said_once(tmp_path, monkeypatch):
    """Value: protects=the log of a machine that has no /sys/class/net; fails_when=the error is written at every read, or a list without the guests' count is sent; survives=the machine getting it back, then losing it again"""
    said = []
    monkeypatch.setattr(nics, "log", lambda text, level: said.append(level))
    monkeypatch.setattr(nics, "os_family", lambda: "linux")
    monkeypatch.setattr(nics, "_default_routes", lambda *asked: {})
    net = tmp_path / "net"
    for there in (False, False, True, False):
        monkeypatch.setattr(nics, "_next_read", 0.0)
        monkeypatch.setattr(nics.network, "SYS_CLASS_NET", str(net))
        if there:
            net.mkdir()
        assert _round() == {"network_interfaces": None}
        if there:
            net.rmdir()
    assert said == ["error", "debug", "error"]


def test_what_cannot_be_read_is_null(tmp_path):
    link = _card(2, flags=None, address=None, mtu=None, uevent=None)
    vlan = _link(3, uevent="DEVTYPE=vlan")
    rows = _rows(_send_linux(tmp_path, {"eth0": link, "vlan7": vlan}))
    assert [rows["eth0"][key] for key in ("state", "mac", "mtu", "speed_bps")] == [
        None
    ] * 4
    # Inside a container, its parent is outside.
    assert (rows["vlan7"]["vlan_id"], rows["vlan7"]["vlan_parent"]) == (None, None)


def test_an_alias_is_an_address_of_its_interface(tmp_path):
    second = ["ipv4", "192.0.2.77", "255.255.255.0"]
    data = _send_linux(
        tmp_path, {"eth0": _card(2)}, {"eth0": [_V4], "eth0:1": [second]}
    )
    assert _rows(data)["eth0"]["addresses"] == ["192.0.2.10/24", "192.0.2.77/24"]


@pytest.mark.parametrize(
    "broken",
    [["ipv4", "not an address", None], ["ipv4", "192.0.2.11", "not a mask"]],
    ids=["address", "mask"],
)
def test_an_address_that_does_not_parse_costs_only_itself(tmp_path, broken):
    data = _send_linux(tmp_path, {"eth0": _card(2)}, {"eth0": [broken, _V4]})
    assert _rows(data)["eth0"]["addresses"] == ["192.0.2.10/24"]


@pytest.mark.parametrize(
    "flags, operstate, kept",
    [
        ("0x1003", "up", ["169.254.7.7/16"]),
        ("0x1003", "down", []),
        ("0x1002", "down", []),
        (None, "down", []),
    ],
    ids=["up", "down", "off", "unknown"],
)
def test_a_169_254_address_is_sent_only_when_up(tmp_path, flags, operstate, kept):
    link = _card(2, flags=flags, operstate=operstate)
    own = ["ipv4", "169.254.7.7", "255.255.0.0"]
    row = _rows(_send_linux(tmp_path, {"eth0": link}, {"eth0": [own]}))["eth0"]
    assert (row["addresses"], row["addresses_left_out"]) == (kept, 0)


def test_one_address_with_several_peers_is_sent_and_counted_once(tmp_path):
    peers = [["ipv4", "10.0.0.1", "255.255.255.255"]] * 16
    other = ["ipv4", "10.0.1.1", "255.255.255.255"]
    link = _link(3, dirs=["tun_flags"])
    row = _rows(_send_linux(tmp_path, {"wg0": link}, {"wg0": [*peers, other]}))["wg0"]
    assert row["addresses"] == ["10.0.0.1/32", "10.0.1.1/32"]
    assert row["addresses_left_out"] == 0


# --- the cap --------------------------------------------------------------


def test_past_the_cap_the_default_route_then_addresses_then_cards(tmp_path):
    bridge = {"dirs": ["bridge"]}
    model = {f"br{i:02}": _link(100 + i, **bridge) for i in range(40)}
    model.update({f"card{i:02}": _card(200 + i) for i in range(40)})
    model["zz-default"] = _link(300, **bridge)
    model["zz-address"] = _link(301, **bridge)
    model["zz-card"] = _card(302)
    addresses = {"zz-address": [_V4], "zz-card": [_V4]}
    data = _send_linux(tmp_path, model, addresses, {"ipv6": 300})
    section = data["network_interfaces"]
    names = [row["name"] for row in section["interfaces"]]
    assert len(names) == 64
    assert names[:3] == ["zz-default", "zz-card", "zz-address"]
    assert names[3:43] == [f"card{i:02}" for i in range(40)]
    assert names[43:45] == ["br00", "br01"]
    assert section["interfaces_left_out"] == 19


def test_many_cards_without_an_address_never_push_out_an_address(tmp_path):
    """128 SR-IOV functions beside the bridge somebody searches for."""
    model = {f"enp1s0f0v{i}": _card(100 + i) for i in range(128)}
    model["vmbr1"] = _link(2, dirs=["bridge"])
    assert "vmbr1" in _rows(_send_linux(tmp_path, model, {"vmbr1": [_V4]}))


# --- the default route ----------------------------------------------------


def test_a_default_route_that_cannot_be_asked_is_unknown(tmp_path):
    with patch.object(nics, "_default_routes", return_value=None):
        data = _send_linux(tmp_path, {"eth0": _card(2)})
    assert _rows(data)["eth0"]["default_route"] is None


def _ask_failing(code):
    """IPv4 has a route; IPv6 answers with the error *code*."""

    def ask(family, address):
        if family == socket.AF_INET6:
            raise OSError(code, "no")
        return 2

    return ask


@pytest.mark.parametrize(
    "code",
    [
        errno.ENETUNREACH,
        errno.EHOSTUNREACH,
        errno.EADDRNOTAVAIL,
        errno.EAFNOSUPPORT,
    ],
)
def test_no_route_and_a_family_switched_off_are_answers(code):
    routes = nics._default_routes(_ask_failing(code), errno.EAFNOSUPPORT)
    assert routes == {"ipv4": 2, "ipv6": None}


@pytest.mark.parametrize("code", [errno.EPERM, errno.EAFNOSUPPORT])
def test_any_other_error_is_unknown(code):
    assert nics._default_routes(_ask_failing(code), errno.EOPNOTSUPP) is None


@pytest.mark.parametrize(
    "code, expected",
    [(errno.EPERM, None), (errno.EOPNOTSUPP, []), (errno.EAFNOSUPPORT, None)],
    ids=["refused", "IPv6 switched off", "no rtnetlink here"],
)
def test_linux_sends_unknown_or_none(tmp_path, code, expected):
    ask = nics._default_routes
    failing = _Socket(error=OSError(code, "no"))
    with patch.object(
        nics, "_default_routes", lambda _, family_off: ask(failing.ask, family_off)
    ):
        data = _send_linux(tmp_path, {"eth0": _card(2)})
    assert _rows(data)["eth0"]["default_route"] == expected


@pytest.mark.parametrize(
    "code, expected",
    [(errno.EACCES, None), (errno.EAFNOSUPPORT, []), (errno.ENETUNREACH, [])],
    ids=["refused", "family switched off", "no route"],
)
def test_windows_sends_unknown_or_none(code, expected):
    failing = _Socket(error=OSError(code, "no"))
    stats = {"Ethernet": {"isup": True, "speed": 0, "mtu": 1500}}
    data = _send_other(stats, {"Ethernet": [_V4]}, failing.ask)
    assert _rows(data)["Ethernet"]["default_route"] == expected


def test_an_adapter_that_is_down_never_carries_the_default_route():
    stats = {
        "Ethernet": {"isup": False, "speed": 0, "mtu": 1500},
        "Ethernet 2": {"isup": True, "speed": 0, "mtu": 1500},
    }
    addresses = {"Ethernet": [_V4], "Ethernet 2": [_V4]}
    rows = _rows(_send_other(stats, addresses, {"ipv4": "192.0.2.10"}))
    assert rows["Ethernet 2"]["default_route"] == ["ipv4"]
    assert rows["Ethernet"]["default_route"] == []


class _Socket:
    """A socket that answers *reply* and remembers what it was given."""

    def __init__(self, reply=b"", source=None, error=None):
        self.reply, self.source, self.error = reply, source, error
        self.sent = self.connected = None

    def __call__(self, *args):
        self.args = args
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def sendto(self, message, address):
        self.sent = message

    def recv(self, size):
        return self.reply

    def connect(self, address):
        self.connected = address
        if self.error:
            raise self.error

    def ask(self, family, address):
        raise self.error

    def getsockname(self):
        return (self.source, 40000)


def _reply(message, body):
    return struct.pack("=IHHII", 16 + len(body), message, 0, 1, 1) + body


def _route_reply(attributes, kind=1):
    head = struct.pack("=BBBBBBBBI", 2, 32, 0, 0, 254, 0, 0, kind, 0)
    return _reply(24, head + attributes)


def _asked(fake, ask, *args):
    with patch.object(nics.socket, "socket", fake), patch.object(
        nics.socket, "AF_NETLINK", 16, create=True
    ):
        return ask(*args)


_DST = struct.pack("=HH4s", 8, 1, b"\xc6\x29\x00\x04")
_OIF = struct.pack("=HHi", 8, 4, 7)
_ODD = struct.pack("=HHBxxx", 5, 9, 1)


@pytest.mark.parametrize(
    "reply, index",
    [
        (_route_reply(_DST + _ODD + _OIF), 7),
        (_route_reply(_DST), None),
        (_route_reply(struct.pack("=HHi", 0, 9, 0)), None),
        (_route_reply(_OIF, kind=7), None),
    ],
    ids=["a route", "no interface", "a length of 0", "unreachable"],
)
def test_outgoing_index_reads_the_kernels_answer(reply, index):
    fake = _Socket(reply)
    assert _asked(fake, nics._outgoing_index, socket.AF_INET, "198.41.0.4") == index
    assert fake.args == (16, socket.SOCK_RAW, 0)
    length, message, flags = struct.unpack_from("=IHH", fake.sent)
    assert (length, message, flags) == (len(fake.sent), 26, 1)
    assert fake.sent.endswith(_DST)


def test_outgoing_index_raises_the_kernels_error():
    fake = _Socket(_reply(2, struct.pack("=i16x", -errno.EPERM)))
    with pytest.raises(OSError) as raised:
        _asked(fake, nics._outgoing_index, socket.AF_INET, "198.41.0.4")
    assert raised.value.errno == errno.EPERM


def _send_through(root, kernel):
    """The machine's two cards, the default route asked through *kernel*."""
    ask = nics._default_routes
    question = nics._outgoing_index

    def routes(_, family_off):
        return _asked(kernel, ask, question, family_off)

    with patch.object(nics, "_default_routes", routes):
        data = _send_linux(root, {"eth0": _card(7), "eth1": _card(8)})
    return {name: row["default_route"] for name, row in _rows(data).items()}


@pytest.mark.parametrize(
    "code", [errno.EINVAL, errno.EACCES], ids=["blackhole", "prohibit"]
)
def test_ipv6_closed_by_a_route_leaves_ipv4_its_own(tmp_path, code):
    class Kernel(_Socket):
        def recv(self, size):
            if self.sent[16] == socket.AF_INET:
                return _route_reply(_OIF)
            return _reply(2, struct.pack("=i16x", -code))

    assert _send_through(tmp_path, Kernel()) == {"eth0": ["ipv4"], "eth1": []}


@pytest.mark.parametrize("code", [errno.EINVAL, errno.EACCES])
@pytest.mark.parametrize("step", ["__call__", "sendto"], ids=["socket", "send"])
def test_the_same_error_of_the_socket_is_unknown(tmp_path, code, step):
    def refuse(*args):
        raise OSError(code, "no")

    kernel = type("Kernel", (_Socket,), {step: refuse})()
    assert _send_through(tmp_path, kernel) == {"eth0": None, "eth1": None}


def _link_reply(kind, nested=0):
    info = struct.pack("=HH", 4 + len(kind), 1) + kind
    info = struct.pack("=HH", 4 + len(info), 18 | nested) + info
    return _reply(16, struct.pack("=BxHiII", 0, 1, 3, 0, 0) + _ODD + info)


@pytest.mark.parametrize("nested", [0, 0x8000], ids=["plain", "flagged as nested"])
def test_kernel_kind_reads_the_name(nested):
    fake = _Socket(_link_reply(b"gretap\0", nested))
    assert _asked(fake, nics._kernel_kind, 3) == "gretap"
    length, message, flags = struct.unpack_from("=IHH", fake.sent)
    assert (length, message, flags) == (len(fake.sent), 18, 1)
    assert struct.unpack_from("=i", fake.sent, 20)[0] == 3


def test_kernel_kind_is_none_without_an_answer():
    fake = _Socket(_reply(2, struct.pack("=i16x", -errno.ENODEV)))
    assert _asked(fake, nics._kernel_kind, 3) is None


def test_outgoing_address_is_the_one_the_system_picks():
    fake = _Socket(source="2001:db8::5%3")
    with patch.object(nics.socket, "socket", fake):
        assert nics._outgoing_address(socket.AF_INET6, "2001:db8::1") == "2001:db8::5"
    # A datagram socket, connected and never written to.
    assert fake.args == (socket.AF_INET6, socket.SOCK_DGRAM)
    assert fake.connected == ("2001:db8::1", 53)
    assert fake.sent is None


# --- the VLAN's number ----------------------------------------------------


def test_vlan_id_asks_the_kernel_by_the_interfaces_name():
    asked = []

    def ioctl(fd, request, question):
        asked.append((request, question))
        return struct.pack("=i24si24x", 9, b"eth0.7", 7)

    with patch.dict(sys.modules, fcntl=SimpleNamespace(ioctl=ioctl)):
        assert nics._vlan_id("eth0.7") == 7
    ((request, question),) = asked
    assert request == 0x8982
    assert len(question) == 56
    assert question[:11] == struct.pack("=i7s", 9, b"eth0.7")


def test_vlan_id_is_none_when_the_kernel_refuses():
    def ioctl(fd, request, question):
        raise OSError("not a VLAN")

    with patch.dict(sys.modules, fcntl=SimpleNamespace(ioctl=ioctl)):
        assert nics._vlan_id("eth0") is None


# --- Windows, macOS -------------------------------------------------------


def test_macos_loopback_is_told_by_its_flags():
    stats = {
        "lo0": {"isup": True, "speed": 0, "mtu": 16384, "flags": "up,loopback"},
        "en0": {"isup": True, "speed": 10**9, "mtu": 1500, "flags": "up"},
    }
    loopback = ["ipv4", "127.0.0.1", "255.0.0.0"]
    data = _send_other(
        stats, {"lo0": [loopback], "en0": [_V4]}, {"ipv4": "192.0.2.10"}, "darwin"
    )
    rows = _rows(data)
    assert list(rows) == ["en0"]
    assert rows["en0"]["default_route"] == ["ipv4"]
    # A speed no card has is no speed.
    assert rows["en0"]["speed_bps"] is None


def test_windows_loopback_with_an_address_of_its_own_is_sent():
    """A load balancer's address on a server that answers clients itself."""
    name = "Loopback Pseudo-Interface 1"
    stats = {
        name: {"isup": True, "speed": 1073, "mtu": 2**32 - 1},
        "Ethernet 2": {"isup": True, "speed": 1000, "mtu": 1500},
        "Ethernet": {"isup": True, "speed": 1000, "mtu": 1500},
    }
    vip = ["ipv4", "203.0.113.80", "255.255.255.255"]
    loopback = ["ipv4", "127.0.0.1", "255.0.0.0"]
    rows = _rows(_send_other(stats, {name: [loopback, vip]}, {}))
    # By name after what counts, whatever the order the system lists them in.
    assert list(rows) == [name, "Ethernet", "Ethernet 2"]
    assert rows[name]["addresses"] == ["203.0.113.80/32"]
    assert rows[name]["mtu"] is None


# --- this very machine ----------------------------------------------------


def test_this_machine_answers():
    """No model: the system the tests run on is read for real."""
    data = _round()["network_interfaces"]
    assert data["interfaces"]
    for row in data["interfaces"]:
        assert row["state"] in ("up", "down", "off")
        assert row["default_route"] is not None
        for address in row["addresses"]:
            assert re.fullmatch(r"[0-9a-f.:]+(/\d+)?", address)
