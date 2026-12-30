"""The machine's own network interfaces and their addresses.

Read from what the kernel tells any account: psutil for the addresses,
/sys/class/net for the rest on Linux, and the route a packet would take for the
default route. Nothing is started and nothing is sent on the network. What
belongs to a container, a pod or a VM is only counted. The message is the
contract of tests/fixtures/network_interfaces_contract_payload.json.
"""

import errno
import ipaddress
import os
import re
import socket
import struct
import time

import psutil

from fivenines_agent import network
from fivenines_agent.bounded import WorkerTimeout, call_bounded
from fivenines_agent.debug import debug, log
from fivenines_agent.env import os_family
from fivenines_agent.scrub import as_int, scrub_str

MAX_INTERFACES = 64
MAX_ADDRESSES = 16

# Once a minute. Under 60 because the rounds of an agent at 60s are not exactly
# 60s apart here: at 60, one that comes a few ms early would wait for the next.
READ_EVERY = 55

# sysfs and rtnetlink answer from memory; only a stuck kernel takes this long.
READ_TIMEOUT = 5

# The answer between two reads: the dispatcher leaves the key out.
NOT_THIS_ROUND = object()

# /sys/class/net/<if>/type (ARPHRD_*): PPP, IPIP, IP6IP6, SIT, GRE, GRE over
# IPv6, and "none", which WireGuard, tun and XFRM interfaces have.
_LOOPBACK_TYPE = "772"
_TUNNEL_TYPES = {"512", "768", "769", "776", "778", "823", "65534"}
# These two look like a card by their type; DEVTYPE names them.
_TUNNEL_DEVTYPES = {"vxlan", "geneve"}
# And for these only the kernel's own name of the kind does.
_TUNNEL_KINDS = {"gretap", "ip6gretap", "erspan", "ip6erspan"}
# The pairs whose other end is a container's (netkit is Cilium's).
_PAIR_KINDS = {"veth", "netkit"}

# What Docker, Calico, Cilium, the AWS and Google CNIs and systemd-nspawn call
# the host's end of a container's veth. Some of these carry an address.
_ENGINE_NAMES = ("veth", "cali", "lxc", "eni", "gke", "ve-")

# Where the default route leads is asked with an address far away: the one of
# a.root-servers.net, which no machine has a route of its own for. The system
# only looks its routes up; no packet leaves.
_FAR_AWAY = {
    "ipv4": (socket.AF_INET, "198.41.0.4"),
    "ipv6": (socket.AF_INET6, "2001:503:ba3e::2:30"),
}

# The system's answer when nothing leads there, or no address to leave with.
_NO_ROUTE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL}

_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")

_next_read = 0.0
# The thread of a read that outlived READ_TIMEOUT: none starts beside it.
_stalled_worker = None
# Whether the absence of /sys/class/net was said: once, not at every read.
_no_sysfs_said = False


def network_interfaces():
    """The message, None when the read failed, NOT_THIS_ROUND between two."""
    global _next_read, _stalled_worker
    now = time.monotonic()
    if now < _next_read:
        return NOT_THIS_ROUND
    _next_read = now + READ_EVERY
    if _stalled_worker is not None and _stalled_worker.is_alive():
        log("network_interfaces: the previous read is still blocked", "debug")
        return None
    try:
        return call_bounded(_read, READ_TIMEOUT, name="network-interfaces")
    except WorkerTimeout as stalled:
        _stalled_worker = stalled.worker
        log(f"network_interfaces: read blocked for {READ_TIMEOUT}s", "error")
        return None


@debug("network_interfaces")
def _read():
    snics = psutil.net_if_addrs()
    if os_family() == "linux":
        rows, guests = _linux_rows(snics)
    else:
        rows, guests = _other_rows(snics), 0
    if not rows:
        return None
    rows.sort(
        key=lambda row: (
            not row["default_route"],
            not row["addresses"],
            row["type"] != "physical",
            row["name"],
        )
    )
    return {
        "interfaces": rows[:MAX_INTERFACES],
        "guests_left_out": guests,
        "interfaces_left_out": max(0, len(rows) - MAX_INTERFACES),
    }


def _row(name, addresses, **fields):
    row = {
        "name": scrub_str(name),
        "type": None,
        "state": None,
        "mac": None,
        "mtu": None,
        "speed_bps": None,
        "member_of": None,
        "vlan_id": None,
        "vlan_parent": None,
        "addresses": addresses[:MAX_ADDRESSES],
        "addresses_left_out": max(0, len(addresses) - MAX_ADDRESSES),
        "default_route": None,
    }
    row.update(fields)
    return row


def _addresses(snics, state):
    """ "address/prefix" of each, without loopback nor link-local IPv6.

    A 169.254 address stays on an interface that is up, where it says that DHCP
    did not answer; an adapter without a cable gives itself one for nothing.
    One address with several peers (point to point) is one address.
    """
    found = {}
    for snic in snics:
        if snic.family not in (socket.AF_INET, socket.AF_INET6):
            continue
        try:
            # Windows puts a %scope on global IPv6 addresses too.
            address = ipaddress.ip_address(snic.address.partition("%")[0])
            mask = int(ipaddress.ip_address(snic.netmask)) if snic.netmask else None
        except ValueError:
            continue
        if address.is_loopback:
            continue
        if address.is_link_local and (address.version == 6 or state != "up"):
            continue
        prefix = "" if mask is None else f"/{bin(mask).count('1')}"
        found.setdefault(address, f"{address}{prefix}")
    return list(found.values())


def _mac(text):
    mac = (text or "").replace("-", ":").lower()
    if _MAC.fullmatch(mac) and mac != "00:00:00:00:00:00":
        return mac
    return None


def _mtu(value):
    mtu = as_int(value)
    # Windows says 2^32-1 of its loopback: no limit.
    return mtu if mtu is not None and 0 < mtu < 2**32 - 1 else None


# --- the default route ----------------------------------------------------


def _default_routes(ask, family_off):
    """{family: ask(family, far address)}, None when it cannot be asked.

    A family without a route is None, and so is one that the system has not:
    *family_off* is the error that says so.
    """
    routes = {}
    for name, far in _FAR_AWAY.items():
        try:
            routes[name] = ask(*far)
        except OSError as error:
            if error.errno != family_off and error.errno not in _NO_ROUTE:
                return None
            routes[name] = None
    return routes


def _families(routes, leads_here):
    if routes is None:
        return None
    return [
        family
        for family, route in routes.items()
        if route is not None and leads_here(route)
    ]


class _KernelError(OSError):
    """An error that is the kernel's answer, not one of the socket."""


def _ask_kernel(message, body):
    """The kernel's answer to one rtnetlink question; its error is raised."""
    header = struct.pack("=IHHII", 16 + len(body), message, 1, 1, 0)
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as kernel:
        kernel.sendto(header + body, (0, 0))
        reply = kernel.recv(65536)
    if struct.unpack_from("=H", reply, 4)[0] == 2:  # NLMSG_ERROR
        raise _KernelError(-struct.unpack_from("=i", reply, 16)[0], "rtnetlink")
    return reply


def _attribute(data, wanted):
    """The content of the attribute *wanted*, empty when it is not there."""
    at = 0
    while at + 4 <= len(data):
        length, kind = struct.unpack_from("=HH", data, at)
        if kind & 0x3FFF == wanted:
            return data[at:][4:length]
        at += max(4, (length + 3) & ~3)
    return b""


def _outgoing_index(family, address):
    """Linux: the index of the interface a packet to *address* leaves by.

    What `ip route get` asks (RTM_GETROUTE), so the kernel's own choice, policy
    rules and VPNs included. None when it has no route.
    """
    packed = socket.inet_pton(family, address)
    body = struct.pack("=BBBBBBBBI", family, len(packed) * 8, 0, 0, 0, 0, 0, 0, 0)
    body += struct.pack("=HH", 4 + len(packed), 1) + packed  # RTA_DST
    try:
        reply = _ask_kernel(26, body)
    except _KernelError as error:
        # What a "blackhole" and a "prohibit" route answer: nothing leaves.
        if error.errno in (errno.EINVAL, errno.EACCES):
            return None
        raise
    index = _attribute(reply[28:], 4)  # RTA_OIF
    # Of type "unicast": an "unreachable" is no route.
    return struct.unpack("=i", index)[0] if reply[23] == 1 and index else None


def _outgoing_address(family, address):
    """Elsewhere: the address of this machine a packet to *address* leaves with.

    Connecting a UDP socket sends nothing.
    """
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        probe.connect((address, 53))
        source = probe.getsockname()[0]
    return str(ipaddress.ip_address(source.partition("%")[0]))


# --- Linux ----------------------------------------------------------------


def _linux_rows(snics):
    """(the rows of the machine's own interfaces, how many are a guest's).

    No row without /sys/class/net: psutil alone does not tell what is a guest's.
    """
    global _no_sysfs_said
    try:
        names = sorted(os.listdir(network.SYS_CLASS_NET))
    except FileNotFoundError as error:
        log(f"network_interfaces: {error}", "debug" if _no_sysfs_said else "error")
        _no_sysfs_said = True
        return [], 0
    _no_sysfs_said = False

    by_name = {}
    for label, found in snics.items():
        # An alias of old (eth0:1) is one more address of its interface.
        name = label.partition(":")[0]
        by_name.setdefault(name, []).extend(found)
    routes = _default_routes(_outgoing_index, errno.EOPNOTSUPP)

    rows, guests, kinds, masters = [], 0, {}, {}
    for name in names:
        path = os.path.join(network.SYS_CLASS_NET, name)
        try:
            entries = set(os.listdir(path))
        except (FileNotFoundError, NotADirectoryError):
            continue  # just gone, or the bonding_masters file
        link = _Link(name, path, entries, by_name.get(name, []), routes)
        if link.index is None:
            continue  # gone meanwhile
        kinds[name] = link.kind
        if link.is_guest():
            guests += 1
        elif not link.is_leftover():
            masters[len(rows)] = link.master
            rows.append(link.row())
    for position, master in masters.items():
        # An Open vSwitch or a VRF is a master too, and neither of the two.
        if kinds.get(master) in ("bridge", "bond"):
            rows[position]["member_of"] = scrub_str(master)
    return rows, guests


class _Link:
    """One entry of /sys/class/net."""

    def __init__(self, name, path, entries, snics, routes):
        def read(attr):
            return network._read_sysfs_net(name, attr)

        self.name = name
        self.entries = entries
        self.uevent = (read("uevent") or "").split()
        self.arp_type = read("type")
        self.kind = self._kind()
        self.lower = [e[6:] for e in entries if e.startswith("lower_")]
        self.master = _link_target(path, "master")
        # A card that Xen's dom0 gives to a VM (vif1.0) has a device too.
        self.is_xen = _link_target(path, "device", "subsystem") == "xen-backend"
        self.state = _state(read("flags"), read("operstate"))
        self.addresses = _addresses(snics, self.state)
        self.mac = _mac(read("address"))
        self.mtu = _mtu(read("mtu"))
        self.iflink = as_int(read("iflink"))
        # Last: an interface that still has it had all the others.
        self.index = as_int(read("ifindex"))
        self.default_route = _families(routes, lambda index: index == self.index)
        # Linked to an interface that is not below it here: one end of a veth,
        # or a gretap, which nothing in /sys tells from it.
        self.is_linked = (
            None not in (self.iflink, self.index)
            and self.iflink != self.index
            and not self.lower
        )
        if (
            self.is_linked
            and (self.kind, self.arp_type) == ("virtual", "1")
            and not name.startswith(_ENGINE_NAMES)
            and _kernel_kind(self.index) in _TUNNEL_KINDS
        ):
            self.kind = "tunnel"

    def _kind(self):
        if "bridge" in self.entries:
            return "bridge"
        if "bonding" in self.entries:
            return "bond"
        if "DEVTYPE=vlan" in self.uevent:
            return "vlan"
        if "device" in self.entries:
            return "physical"
        if (
            "tun_flags" in self.entries
            or self.arp_type in _TUNNEL_TYPES
            or any(f"DEVTYPE={kind}" in self.uevent for kind in _TUNNEL_DEVTYPES)
        ):
            return "tunnel"
        return "virtual"

    def is_guest(self):
        """True for what belongs to a container, a pod or a VM."""
        if self.default_route:
            return False
        if "macvtap" in self.entries or self.is_xen:
            return True
        if "tun_flags" in self.entries:
            # A VM's tap is plugged into a bridge. One that is off is what an
            # old libvirt keeps there, and one in a VRF is the machine's.
            return (
                self.state != "off"
                and self.master is not None
                and (self.master == "ovs-system" or network._is_bridge(self.master))
            )
        if self.kind == "bridge":
            return self.name.startswith("fwbr")  # Proxmox's, one per guest card
        if self.kind != "virtual" or self.lower:
            return False
        # A veth. Inside a container the machine's own eth0 is one too, and has
        # an address.
        is_veth = self.is_linked and self.iflink != 0
        named = self.name.startswith(_ENGINE_NAMES)
        if not self.addresses:
            return named or is_veth
        if not named:
            return False
        # An interface somebody made can be called ve-backup: the kernel tells
        # it from a veth whose two ends have one index. Without its answer, the
        # name stands.
        return is_veth or _kernel_kind(self.index) in _PAIR_KINDS | {None}

    def is_leftover(self):
        """True for a loopback with nothing of its own, and for what a kernel
        module makes when it loads (tunl0, sit0, dummy0, bond0)."""
        if self.addresses:
            return False
        if self.arp_type == _LOOPBACK_TYPE:
            return True
        return self.state == "off" and (
            self.kind in ("virtual", "tunnel")
            or (self.kind == "bond" and not self.lower)
        )

    def row(self):
        vlan = self.kind == "vlan"
        # A tun says 10 Mbit/s and a veth 10 Gbit/s, whatever is behind.
        is_veth = self.kind == "virtual" and self.is_linked
        has_speed = self.kind != "tunnel" and not is_veth
        return _row(
            self.name,
            self.addresses,
            type=self.kind,
            state=self.state,
            mac=self.mac,
            mtu=self.mtu,
            speed_bps=network._link_speed_bps(self.name) if has_speed else None,
            vlan_id=_vlan_id(self.name) if vlan else None,
            vlan_parent=scrub_str(self.lower[0]) if vlan and self.lower else None,
            default_route=self.default_route,
        )


def _link_target(*path):
    try:
        return os.path.basename(os.readlink(os.path.join(*path)))
    except OSError:
        return None


def _kernel_kind(index):
    """The kernel's name of the kind (RTM_GETLINK), None without an answer."""
    try:
        reply = _ask_kernel(18, struct.pack("=BxHiII", 0, 0, index, 0, 0))
    except OSError:
        return None
    # IFLA_INFO_KIND, in IFLA_LINKINFO.
    kind = _attribute(_attribute(reply[32:], 18), 1)
    return kind.rstrip(b"\0").decode("ascii", "replace")


def _state(flags, operstate):
    if flags is None or operstate is None:
        return None
    if not int(flags, 16) & 1:  # IFF_UP
        return "off"
    # "unknown" is a driver that does not follow its link (a tunnel, OVS).
    return "up" if operstate in ("up", "unknown") else "down"


def _vlan_id(name):
    """The kernel's answer to GET_VLAN_VID_CMD: /proc/net/vlan is root's."""
    import fcntl

    question = struct.pack("=i24s24sh2x", 9, os.fsencode(name), b"", 0)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as any_socket:
            answer = fcntl.ioctl(any_socket, 0x8982, question)  # SIOCGIFVLAN
    except OSError:
        return None
    return struct.unpack_from("=i", answer, 28)[0]


# --- Windows, macOS -------------------------------------------------------


def _other_rows(snics):
    """What psutil knows: neither the kind of an interface nor its bridge."""
    routes = _default_routes(_outgoing_address, errno.EAFNOSUPPORT)
    rows = []
    for name, stats in psutil.net_if_stats().items():
        found = snics.get(name, [])
        state = "up" if stats.isup else "down"
        addresses = _addresses(found, state)
        loopback = network._is_loopback(name) or "loopback" in stats.flags
        if loopback and not addresses:
            continue
        # An adapter that is down can hold the address of the one that is up.
        own = {a.partition("/")[0] for a in addresses if state == "up"}
        macs = [snic.address for snic in found if snic.family == psutil.AF_LINK]
        rows.append(
            _row(
                name,
                addresses,
                state=state,
                mac=_mac(macs[0]) if macs else None,
                mtu=_mtu(stats.mtu),
                speed_bps=(
                    stats.speed * 1_000_000
                    if 0 < stats.speed <= network.MAX_LINK_SPEED_MBPS
                    else None
                ),
                default_route=_families(routes, own.__contains__),
            )
        )
    return rows
