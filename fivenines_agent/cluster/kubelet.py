"""What one node's kubelet says of it, of its pods and of their volumes.

One GET of /stats/summary at the address and port the node's status names, on
one connection of its own:

- The certificate is checked against the cluster's CA, for that very address,
  during the handshake. The service account's token is read and sent after it,
  on the same connection: it never reaches who could not be verified, unless
  whoever installed the agent asked for that.
- Every wait on the network is given what is left of the call's time and no
  more. A thread that makes a call is back by then, whatever the kubelet does.
- No redirect is followed: it is an answer like any other, and not a good one.
"""

import http.client
import io
import json
import math
import socket
import ssl
import threading
import time
from typing import NamedTuple

from fivenines_agent.cluster import values
from fivenines_agent.cluster.api import ERROR_OF_STATUS, USER_AGENT, ReadError
from fivenines_agent.cluster.values import obj, objects

PATH = "/stats/summary"

# A pod takes 2 to 6 KB of it, and a node seldom has more than 250.
BODY_MAX = 8 * 1024 * 1024


class Usage(NamedTuple):
    cpu_millis: int | None
    memory_bytes: int | None


class Volume(NamedTuple):
    used_bytes: int | None
    capacity_bytes: int | None
    # Whether that is the size of one of the node's own filesystems.
    on_node_disk: bool


class Summary(NamedTuple):
    usage: dict  # nodes.usage, less source and error
    pods: dict  # {uid, or (namespace, name) of a static pod: Usage}
    volumes: dict  # {(namespace, claim): Volume}
    certificate_end: str | None  # None as well when it was not verified


class KubeletClient:
    """Asks the kubelets of a cluster, from several threads."""

    def __init__(self, server, verify=True):
        self._server = server
        self._verify = verify
        # One answer at a time becomes objects, which take far more memory.
        self._parsing = threading.Lock()
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if verify:
            try:
                self._context.load_verify_locations(server.ca_file)
            except OSError as e:
                raise ReadError("tls_error", type(e).__name__) from None
        else:
            self._context.check_hostname = False
            self._context.verify_mode = ssl.CERT_NONE

    def summary(self, address, port, deadline):
        """The Summary of the node at `address`, by `deadline` on
        time.monotonic(); ReadError when there is none."""
        try:
            with _connect(address, port, deadline) as sock:
                with self._handshake(sock, address, deadline) as tls:
                    end = (tls.getpeercert() or {}).get("notAfter")
                    body = self._ask(tls, address, port, deadline)
        except TimeoutError:
            raise ReadError("timeout", "no answer in time") from None
        except (OSError, http.client.HTTPException) as e:
            raise ReadError("unreachable", type(e).__name__) from None
        with self._parsing:
            try:
                answer = json.loads(body)
            except (ValueError, RecursionError) as e:
                raise ReadError("bad_json", type(e).__name__) from None
            return _reduced(
                answer, values.moment(end and int(ssl.cert_time_to_seconds(end)))
            )

    def _handshake(self, sock, address, deadline):
        try:
            # One wait for the whole handshake, however it trickles in.
            sock.settimeout(_left(deadline))
            return self._context.wrap_socket(sock, server_hostname=address)
        except (ssl.SSLEOFError, ssl.SSLZeroReturnError):
            raise  # hung up on us
        except ssl.SSLError as e:
            raise ReadError("tls_error", type(e).__name__) from None

    def _ask(self, tls, address, port, deadline):
        host = f"[{address}]" if ":" in address else address
        tls.settimeout(_left(deadline))
        tls.sendall(
            (
                f"GET {PATH} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                f"Authorization: Bearer {self._server.token()}\r\n"
                f"User-Agent: {USER_AGENT}\r\n"
                "Accept: application/json\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
        )
        response = http.client.HTTPResponse(_Incoming(tls, deadline), method="GET")
        with response:
            response.begin()
            if response.status != 200:
                raise ReadError(
                    ERROR_OF_STATUS.get(response.status, "http_error"),
                    f"HTTP {response.status}",
                )
            body = response.read(BODY_MAX + 1)
        if len(body) > BODY_MAX:
            raise ReadError("bad_json", "too large")
        return body


def _left(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def _connect(address, port, deadline):
    # An address, never a name: nothing to resolve.
    return socket.create_connection((address, port), timeout=_left(deadline))


class _Incoming(io.RawIOBase):
    """A socket as http.client reads one, each wait given what is left."""

    def __init__(self, sock, deadline):
        super().__init__()
        self._sock = sock
        self._deadline = deadline

    def makefile(self, _mode):
        return io.BufferedReader(self, 64 * 1024)

    def readable(self):
        return True

    def readinto(self, buffer):
        self._sock.settimeout(_left(self._deadline))
        return self._sock.recv_into(buffer)


# The answer


def _reduced(answer, certificate_end):
    node = obj(obj(answer).get("node"))
    if not node:
        raise ReadError("bad_json", "not a summary")
    disk, runtime = obj(node.get("fs")), obj(node.get("runtime"))
    image_disk = obj(runtime.get("imageFs"))
    own_disks = {
        _bytes(filesystem, "capacityBytes")
        for filesystem in (disk, image_disk, obj(runtime.get("containerFs")))
    } - {None}
    usage = {
        **_usage([node])._asdict(),
        "disk_used_bytes": _bytes(disk, "usedBytes"),
        "disk_capacity_bytes": _bytes(disk, "capacityBytes"),
        "image_disk_used_bytes": _bytes(image_disk, "usedBytes"),
        "image_disk_capacity_bytes": _bytes(image_disk, "capacityBytes"),
    }
    pods, volumes = {}, {}
    for pod in objects(obj(answer).get("pods")):
        reference = obj(pod.get("podRef"))
        # The kubelet gives a static pod a uid of its own, which is no UUID,
        # and the API server another one.
        key = values.uuid(reference.get("uid")) or (
            values.string(reference.get("namespace")),
            values.string(reference.get("name")),
        )
        pods[key] = _usage(objects(pod.get("containers")))
        for volume in objects(pod.get("volume")):
            claim = obj(volume.get("pvcRef"))
            used, capacity = (
                _bytes(volume, name) for name in ("usedBytes", "capacityBytes")
            )
            if claim and (used, capacity) != (None, None):
                key = (
                    values.string(claim.get("namespace")),
                    values.string(claim.get("name")),
                )
                volumes[key] = Volume(used, capacity, capacity in own_disks)
    return Summary(usage, pods, volumes, certificate_end)


def _bytes(found, name):
    return values.size(found.get(name))


def _usage(parts):
    """The sum over `parts`, containers or a node. A container the kubelet
    says nothing of does not run; one it knows by half leaves that half
    unknown."""
    cpu, memory = [], []
    for part in parts:
        cores = obj(part.get("cpu")).get("usageNanoCores")
        used = obj(part.get("memory")).get("workingSetBytes")
        if (cores, used) != (None, None):
            cpu.append(values.size(cores))
            memory.append(values.size(used))
    if not cpu:
        return Usage(None, None)
    return Usage(
        None if None in cpu else values.count(math.ceil(sum(cpu) / 10**6)),
        None if None in memory else values.size(sum(memory)),
    )
