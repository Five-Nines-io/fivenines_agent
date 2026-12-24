"""What one node's kubelet says of it, of its pods and of their volumes.

One GET of /stats/summary at the address and port the node's status names, on
one connection of its own:

- The certificate is checked against the cluster's CA, for that very address,
  during the handshake. The service account's token is read and sent after it,
  on the same connection: it never reaches who could not be verified, unless
  whoever installed the agent asked for that.
- Every wait is given what is left of the call's time and no more, and what is
  received is counted. Whatever the kubelet does, a thread that makes a call is
  back by then, or as soon as it has read the answer it is at.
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

# All that is taken from one connection. A pod of 3 containers and 3 volumes
# takes 9 KB of an answer, pressure figures (PSI) included: 2.2 MB for 250 pods,
# and some 450 pods are as many as fit.
RECEIVED_MAX = 4 * 1024 * 1024
_PIECE = 64 * 1024
# The status and the headers: a kubelet's are under 1 KB.
_HEAD_MAX = 16 * 1024

# The cause of a KubeletError when the deadline passed, not of an HTTP status.
NO_ANSWER = "no answer in time"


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
    # {(namespace, claim): Volume}; None once usage.Measures went through them.
    volumes: dict | None
    certificate_end: str | None  # None as well when it was not verified


class KubeletError(ReadError):
    """No figures, but perhaps the end of a certificate that was verified."""

    def __init__(self, error, cause, certificate_end=None):
        super().__init__(error, cause)
        self.certificate_end = certificate_end


class KubeletClient:
    """Asks the kubelets of a cluster, from several threads."""

    def __init__(self, server, verify=True):
        self._server = server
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

    def summary(self, name, address, port, deadline):
        """The Summary of the node `name`, whose kubelet is at `address`, by
        `deadline` on time.monotonic(); KubeletError when there is none."""
        end = None
        try:
            with _connect(address, port, deadline) as sock:
                tls = _Tls(self._context, sock, address, deadline)
                end = tls.certificate_end
                body = self._ask(tls, address, port)
            return self._parsed(body, name, end, deadline)
        except _AnotherNode:
            failure = KubeletError("unreachable", "another node answers there")
        except ReadError as e:
            failure = KubeletError(e.error, e.cause, end)
        except TimeoutError:
            failure = KubeletError("timeout", NO_ANSWER, end)
        except (OSError, http.client.HTTPException) as e:
            failure = KubeletError("unreachable", type(e).__name__, end)
        except (ValueError, RecursionError) as e:
            # What http.client and json make of an answer that is none.
            failure = KubeletError("bad_json", type(e).__name__, end)
        # Out here, it does not hold the exception it comes from, nor the
        # answer with it.
        raise failure

    def _ask(self, tls, address, port):
        host = f"[{address}]" if ":" in address else address
        tls.send(
            (
                f"GET {PATH} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                f"Authorization: Bearer {self._server.token()}\r\n"
                f"User-Agent: {USER_AGENT}\r\n"
                "Accept: application/json\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
        )
        with http.client.HTTPResponse(tls, method="GET") as response:
            response.begin()
            if response.status != 200:
                raise ReadError(
                    ERROR_OF_STATUS.get(response.status, "http_error"),
                    f"HTTP {response.status}",
                )
            # The lines of a body are the sizes of its chunks.
            tls.head_left = RECEIVED_MAX
            # Never read(): it makes room for the length the answer claims.
            body = response.read(RECEIVED_MAX)
            if response.length:
                raise ReadError("bad_json", "cut short")
            return body

    def _parsed(self, body, name, certificate_end, deadline):
        if not self._parsing.acquire(timeout=_left(deadline)):
            raise TimeoutError
        try:
            return _reduced(json.loads(body), name, certificate_end)
        finally:
            self._parsing.release()


def _left(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def _connect(address, port, deadline):
    # An address, never a name: nothing to resolve.
    return socket.create_connection((address, port), timeout=_left(deadline))


class _HungUp(ConnectionError):
    pass


class _Tls(io.RawIOBase):
    """TLS over a connected socket, as http.client reads one.

    OpenSSL is handed what the socket gave, a piece at a time, and never the
    socket: left alone with it, it goes on for as long as a peer sends records
    that hold nothing, and no timeout ends that. Here the time and the bytes
    are counted at each piece, the handshake's included.
    """

    def __init__(self, context, sock, address, deadline):
        """TimeoutError, OSError, or ReadError when it cannot be verified."""
        super().__init__()
        self._sock = sock
        self._deadline = deadline
        self._received = 0
        self.head_left = _HEAD_MAX
        self._incoming, self._outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self._tls = context.wrap_bio(
            self._incoming, self._outgoing, server_hostname=address
        )
        try:
            self._do(self._tls.do_handshake)
        except ssl.SSLError as e:
            raise ReadError("tls_error", type(e).__name__) from None
        end = (self._tls.getpeercert() or {}).get("notAfter")
        self.certificate_end = values.moment(end and int(ssl.cert_time_to_seconds(end)))

    def _do(self, step, *args):
        while True:
            try:
                done = step(*args)
            except ssl.SSLWantReadError:
                self._flush()
                self._receive()
            else:
                self._flush()
                return done

    def _flush(self):
        if self._outgoing.pending:
            self._sock.settimeout(_left(self._deadline))
            self._sock.sendall(self._outgoing.read())

    def _receive(self):
        self._sock.settimeout(_left(self._deadline))
        piece = self._sock.recv(_PIECE)
        if not piece:
            raise _HungUp
        self._received += len(piece)
        if self._received > RECEIVED_MAX:
            raise ReadError("bad_json", f"answer over {RECEIVED_MAX >> 20} MB")
        self._incoming.write(piece)

    def send(self, data):
        self._do(self._tls.write, data)

    def makefile(self, _mode):
        return _Answer(self, _PIECE)

    def readable(self):
        return True

    def readinto(self, buffer):
        try:
            return self._do(self._tls.read, len(buffer), buffer)
        except _HungUp:
            return 0


class _Answer(io.BufferedReader):
    """The lines of an answer, for http.client. It has the email package parse
    the headers, and a few MB of what it takes for parts within parts are
    minutes that no timeout counts."""

    def readline(self, size=-1):
        line = super().readline(size)
        self.raw.head_left -= len(line)
        if self.raw.head_left < 0:
            raise ReadError("bad_json", "headers over 16 KB")
        return line


# The answer


class _AnotherNode(Exception):
    pass


def _reduced(answer, name, certificate_end):
    node = obj(obj(answer).get("node"))
    if not node:
        raise ReadError("bad_json", "not a summary")
    if node.get("nodeName") != name:
        # Its address went from one machine to another. A kubelet always names
        # its node: what does not is something else.
        raise _AnotherNode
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
