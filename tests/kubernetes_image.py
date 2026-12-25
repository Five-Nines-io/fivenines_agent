"""Starts the image of the Kubernetes agent the way a pod does, against the
stub of our server (tests/kubernetes_stub.py) and a small cluster
(tests/kubernetes_api.py):

    python -m tests.kubernetes_image NAME [--summary FILE] [--largest]

Read-only, without a capability, in 256 MiB: it enrolls, pushes twice, 30
seconds apart, says that it is alive and stops when asked to. Its memory and
what it started as go to the summary; with --largest, the memory of a cluster
as large as a push can say. tests/test_kubernetes_image.py runs the
same thing on the program itself, without Docker.
"""

import argparse
import base64
import contextlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from fivenines_agent.cluster import kubelet
from tests import kubernetes_api, kubernetes_objects, kubernetes_stub
from tests.test_cluster_reading import one_of_each


KEY = "example-key-planted"
NODE = "shop-1"
# The two pushes, of which the second comes 30 seconds after the first.
PATIENCE = 90
MEMORY = 256 * 1024 * 1024
PROGRAM = "fivenines_agent.cluster"
PROBE_LIMIT = 20  # seconds


# {address: name} of 500 nodes, each at its own address of this machine. The
# agent asks them in the order of these names, and its own node last.
NODES = {
    f"127.0.{n // 250}.{n % 250 + 1}": f"node-{n:03}" if n else NODE for n in range(500)
}
PODS_A_NODE = 110  # what a kubelet takes, unless it is told otherwise


class _WithSecret(kubernetes_api._Handler):
    """The API server of a cluster where the agent's Secret can be written."""

    def do_PATCH(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        api = self.server.api
        assert self.path == "/api/v1/namespaces/fivenines/secrets/fivenines-agent"
        # Nobody else writes it here: a version that is given is the last one.
        given = body.get("metadata", {}).get("resourceVersion", str(api.version))
        assert given == str(api.version)
        api.secret.update(body["data"])
        api.version += 1
        metadata = {"name": "fivenines-agent", "resourceVersion": str(api.version)}
        secret = {"kind": "Secret", "metadata": metadata, "data": api.secret}
        api.answers[self.path] = [(200, secret)]
        self.do_GET()


def _of_its_node(handler):
    """What the kubelet at the address that was asked says."""
    summaries = handler.server.api.summaries
    body = json.dumps(summaries[handler.connection.getsockname()[0]]).encode("ascii")
    handler.send_response(200)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _fill(cluster):
    """500 nodes and 10,000 pods, on as few nodes as they fit on: the longest
    answers of a kubelet, one after the other. No two nodes use the same, nor
    two pods."""
    k = kubernetes_objects
    names = list(NODES.values())
    for name in ("nodes", "pods"):
        cluster.lists[name].clear()
    for n in range(10_000):
        spec = {"nodeName": names[n // PODS_A_NODE]}
        owner = {"ownerReferences": k.owned_by("ReplicaSet", f"set-{n // 10}")}
        cluster.lists["pods"].append(k.pod(f"checkout-{n}", metadata=owner, spec=spec))
    for n, (address, name) in enumerate(NODES.items()):
        its = cluster.kubelet
        its["status"]["addresses"][0]["address"] = address
        cluster.lists["nodes"].append(k.node(name, **its))
        begin = n * PODS_A_NODE
        pods = range(begin, min(begin + PODS_A_NODE, 10_000))
        stats = [k.pod_stats(f"checkout-{pod}", k.used(pod, 2**26)) for pod in pods]
        of_the_node = {"nodeName": name, **k.used(1000 + n, 3 * 2**30)}
        cluster.summaries[address] = k.summary(*stats, **of_the_node)
    cluster.lists["replicasets"] = [
        k.replicaset(f"set-{n}", f"checkout-{n}") for n in range(1000)
    ]
    cluster.lists["deployments"] = [k.deployment(f"checkout-{n}") for n in range(1000)]


@contextlib.contextmanager
def world(directory, largest=False):
    """(the stub, what the pod's environment says, {path in the pod: path
    here}). The files can be read by the image's own user."""
    parts = {name: directory / name for name in ("api", "account", "key", "secret")}
    for part in parts.values():
        part.mkdir()
    kubernetes_api.certificates(parts["api"], *NODES)
    for name in ("ca.crt", "token"):
        shutil.copy(parts["api"] / name, parts["account"])
    (parts["account"] / "namespace").write_text("fivenines")
    (parts["key"] / "key").write_text(KEY + "\n")
    # What a Secret with an empty entry looks like, mounted.
    (parts["secret"] / "secret").write_text("")
    for part in parts.values():
        part.chmod(0o755)
        for file in part.iterdir():
            file.chmod(0o644)
    with (
        kubernetes_stub.KubernetesStub(key=KEY) as stub,
        kubernetes_api.KubernetesApi(parts["api"], "0.0.0.0") as cluster,
    ):
        # The address that the key may go to stands beside it.
        beside = parts["key"] / "api-url"
        beside.write_text(stub.url)
        beside.chmod(0o644)
        cluster.secret, cluster.version = {"secret": ""}, 1
        cluster._server.RequestHandlerClass = _WithSecret
        one_of_each(cluster)
        cluster.lists["nodes"] = [kubernetes_objects.node(**cluster.kubelet)]
        pod = cluster.lists["pods"][0]["metadata"]["name"]
        stats = kubernetes_objects.pod_stats(pod, kubernetes_objects.used(12, 2**26))
        cluster.summaries = {"127.0.0.1": kubernetes_objects.summary(stats)}
        cluster.fail(kubelet.PATH, _of_its_node)
        if largest:
            _fill(cluster)
        stub.cluster = cluster
        environ = {
            "API_URL": stub.url,
            "NODE_NAME": NODE,
            "CHART_VERSION": "1.0.0",
            "KUBERNETES_SERVICE_HOST": "127.0.0.1",
            "KUBERNETES_SERVICE_PORT": str(cluster.port),
        }
        mounts = {
            "/var/run/secrets/kubernetes.io/serviceaccount": parts["account"],
            "/etc/fivenines/key": parts["key"],
            "/etc/fivenines/secret": parts["secret"],
        }
        yield stub, environ, mounts


def _docker(*args, **options):
    options = {"check": True, "stdout": subprocess.PIPE, "timeout": 60, **options}
    return subprocess.run(["docker", *args], text=True, **options)


class Container:
    """The image, as a pod with a strict security context runs it. Nothing says
    which user it runs as: that is the image's to say."""

    def __init__(self, image, environ, mounts):
        # Its own: remove() must not find a container of somebody else's.
        self.name = f"kubernetes-image-test-{secrets.token_hex(8)}"
        options = ["--read-only", "--cap-drop=ALL", "--network=host"]
        options += ["--security-opt=no-new-privileges"]
        options += [f"--memory={MEMORY}", f"--memory-swap={MEMORY}"]
        # An emptyDir.
        options += ["--tmpfs=/run/fivenines:mode=0777"]
        for name, value in environ.items():
            options += ["--env", f"{name}={value}"]
        for path, here in mounts.items():
            options += ["--volume", f"{here}:{path}:ro"]
        options += ["--pull=never", f"--name={self.name}"]
        try:
            _docker("run", "-d", *options, image)
            self.id = self._inspect("{{.Id}}")
            self.pid = self._inspect("{{.State.Pid}}")
        except BaseException:
            # Nobody else can: there is no Container yet. Docker may have made
            # it all the same when `run` takes too long to say so.
            self.remove()
            raise

    def _inspect(self, what):
        return _docker("inspect", "-f", what, self.name).stdout.strip()

    def running(self):
        return self._inspect("{{.State.Running}}") == "true"

    def probe(self, **environ):
        """The exit status of the liveness probe."""
        options = [f"--env={name}={value}" for name, value in environ.items()]
        command = ["python3.11", "-m", f"{PROGRAM}.alive"]
        return _docker("exec", *options, self.name, *command, check=False).returncode

    def stop(self):
        """Its exit status, once asked to stop."""
        _docker("stop", "-t", "20", self.name)
        return int(self._inspect("{{.State.ExitCode}}"))

    def log(self):
        return _docker("logs", self.name, stderr=subprocess.STDOUT).stdout

    def remove(self):
        _docker("rm", "-f", self.name, check=False)

    def figures(self):
        """What the kernel says of it."""
        status = _status(self.pid)
        assert status["Uid"].split() == ["65532"] * 4, status["Uid"]
        assert int(status["CapEff"], 16) == int(status["CapBnd"], 16) == 0
        assert status["NoNewPrivs"].strip() == "1"
        group = Path(f"/sys/fs/cgroup/system.slice/docker-{self.id}.scope")
        peak = int((group / "memory.peak").read_text()) / 1024 / 1024
        return f"{_memory(status)}, {peak:.0f} MiB counted against its limit"


class Process:
    """The program without its image: `command` instead of the image's own."""

    def __init__(self, command, environ, mounts):
        self.command = command
        account, key, secret = mounts.values()
        self.directory = key.parent
        self.environ = {
            "PATH": os.environ["PATH"],
            "LIVENESS_FILE": str(self.directory / "alive"),
            "SERVICE_ACCOUNT_DIR": str(account),
            "KEY_FILE": str(key / "key"),
            "SECRET_DIR": str(secret),
            **environ,
        }
        self.out = open(self.directory / "log", "w+", encoding="utf-8")
        self.agent = self._start(PROGRAM)

    def _start(self, program, start=subprocess.Popen, **options):
        options = {"env": self.environ, **options}
        options.update(stdout=self.out, stderr=subprocess.STDOUT)
        return start([*self.command, program], **options)

    def running(self):
        return self.agent.poll() is None

    def probe(self, **environ):
        # Killed, and waited for, when it takes longer.
        options = {"env": {**self.environ, **environ}, "timeout": PROBE_LIMIT}
        return self._start(f"{PROGRAM}.alive", subprocess.run, **options).returncode

    def stop(self):
        self.agent.terminate()
        return self.agent.wait(20)

    def log(self):
        self.out.seek(0)
        return self.out.read()

    def remove(self):
        self.agent.kill()
        self.agent.wait()
        self.out.close()

    def figures(self):
        return _memory(_status(self.agent.pid))


def _status(pid):
    lines = Path(f"/proc/{pid}/status").read_text().splitlines()
    return dict(line.split(":", 1) for line in lines)


def _memory(status):
    rest, most = (int(status[key].split()[0]) / 1024 for key in ("VmRSS", "VmHWM"))
    return f"{rest:.0f} MiB at rest, {most:.0f} MiB at most"


def _two_pushes(stub, agent):
    """Wait for them."""
    end = time.monotonic() + PATIENCE
    while [request["call"] for request in stub.requests].count("collect") < 2:
        assert agent.running(), "the agent ended by itself"
        assert time.monotonic() < end, f"no second push within {PATIENCE} seconds"
        time.sleep(0.05)


# What the cluster has one row for each of.
WHOLE = ("nodes", "deployments", "statefulsets", "daemonsets", "pods")


def _same(what, found, wanted):
    """Of two long lists, only what differs is said."""
    wrong = sorted(set(found) ^ set(wanted))[:5]
    assert not wrong and len(found) == len(wanted), f"{what}: {len(found)}, {wrong}"


def _is_right(stub, version):
    """What our server and the cluster received, and what they answered."""
    assert stub.refused == []
    answers = [request["answer"] for request in stub.requests]
    wanted = ["enroll_200_enrolled", "collect_200_stored", "collect_200_stored"]
    assert answers[:3] == wanted and set(answers[3:]) <= {wanted[-1]}, answers
    first, second = (request["body"] for request in stub.requests[1:3])
    for body, seq in ((first, 1), (second, 2)):
        assert body["agent"]["version"] == version, body["agent"]
        assert body["agent"]["seq"] == seq and body["agent"]["node"] == NODE
        found = {body[name]["status"] for name in kubernetes_stub.SECTIONS}
        assert found == {"ok"}, found
        for name in WHOLE:
            rows = [row["name"] for row in body[name]["items"]]
            there = [it["metadata"]["name"] for it in stub.cluster.lists[name]]
            _same(name, rows, there)
    assert first["agent"]["run_id"] == second["agent"]["run_id"]
    # What each node and each pod uses: that the image can ask a kubelet, not
    # that each figure is read right, which is for test_cluster_usage.py. A read
    # that is cut goes on at the next one: two reach every kubelet.
    said = {"nodes": {}, "pods": {}}
    for summary in stub.cluster.summaries.values():
        node = summary["node"]
        said["nodes"][node["nodeName"]] = node["cpu"]["usageNanoCores"] // 10**6
        for pod in summary["pods"]:
            (container,) = pod["containers"]
            millis = container["cpu"]["usageNanoCores"] // 10**6
            said["pods"][pod["podRef"]["name"]] = millis
    for name, uses in said.items():
        known = set()
        for body in (first, second):
            rows = [row for row in body[name]["items"] if row["usage"]]
            its = {(row["name"], row["usage"]["cpu_millis"]) for row in rows}
            its = {(row, millis) for row, millis in its if millis is not None}
            # Not once and never again.
            assert its, f"push {body['agent']['seq']} measures none of the {name}"
            known |= its
        _same(f"what the {name} use", known, uses.items())


def _hides(log, version, *secret):
    """An empty log would hide everything."""
    assert f"Kubernetes agent {version} on node {NODE}" in log, "its log is lost"
    for hidden in (*secret, "Traceback"):
        assert hidden and hidden not in log


def run(start, directory, version, largest=False):
    """Start the agent with start(environ, mounts) and look at all of it; its
    figures."""
    stored = kubernetes_stub.ANSWERS["collect_200_stored"]["body"]["config"]
    usual = stored["interval_seconds"]
    stored["interval_seconds"] = 30  # the least the contract allows
    try:
        with world(directory, largest) as (stub, environ, mounts):
            agent = start(environ, mounts)
            try:
                _two_pushes(stub, agent)
                figures = agent.figures()
                assert agent.probe() == 0, "the probe says that it is not alive"
                assert agent.probe(LIVENESS_FILE="/nowhere") == 1
                begin = time.monotonic()
                assert agent.stop() == 0, "it did not end well"
                assert time.monotonic() - begin < 10, "it was slow to stop"
                _is_right(stub, version)
                secret = base64.b64decode(stub.cluster.secret["secret"]).decode()
                assert stub.secrets() == [secret], "it kept another secret"
                _hides(agent.log(), version, KEY, kubernetes_api.TOKEN, secret)
            except BaseException:
                print(agent.log(), file=sys.stderr)
                raise
            finally:
                agent.remove()
    finally:
        stored["interval_seconds"] = usual
    return figures


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("--summary", default="/dev/null")
    parser.add_argument("--largest", action="store_true")
    args = parser.parse_args()
    label = "{{index .Config.Labels " + '"org.opencontainers.image.version"' + "}}"
    version = _docker("inspect", "-f", label, args.image).stdout.strip()
    with tempfile.TemporaryDirectory() as directory:

        def start(environ, mounts):
            return Container(args.image, environ, mounts)

        figures = run(start, Path(directory), version, args.largest)
    size = "500 nodes and 10,000 pods" if args.largest else "a small cluster"
    line = f"{os.uname().machine}, version {version}, {size}: {figures}"
    print(line)
    with open(args.summary, "a", encoding="utf-8") as summary:
        summary.write(f"Kubernetes image, {line}\n\n")


if __name__ == "__main__":
    main()
