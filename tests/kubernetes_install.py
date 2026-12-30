"""Installs the Kubernetes agent on a real cluster, the one kubectl talks to,
and looks at what it sends:

    python -m tests.kubernetes_install DIRECTORY PART [--summary FILE]

    helm      install, the same install again, upgrade, uninstall and install
              again: one enrollment, and the cluster is the same one
    manifest  the same with the manifest and kubectl
    reading   the agent's rights, the kubelets with and without their
              certificate, the digests of the machines
    trouble   a kill for lack of memory, then the loss of a node

DIRECTORY holds the chart and the manifest as a release has them
(ci/kubernetes-chart.sh release). The cluster is one of kind's
(ci/kubernetes-cluster.sh), with a control plane node and a worker, which pull
the image that these name, by its digest. This machine plays our server
(tests/kubernetes_stub.py) over TLS, with an authority of its own: the agent
speaks plain http to its own machine only.
"""

import argparse
import base64
import contextlib
import json
import os
import re
import shlex
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import requests

from fivenines_agent.machine_identity import BOOT_PREFIX, MACHINE_PREFIX, digest_of
from tests import kubernetes_api, kubernetes_stub
from tests.kubernetes_chart import GOES_ON
from tests.test_kubernetes_chart import (
    AGENT,
    KEY_FILES,
    NAMESPACE,
    ROOT,
    image_of,
    objects,
)

KEY = "example-key-planted"
CONTROL_PLANE = "node-role.kubernetes.io/control-plane"
# The agent's turns are 30 seconds apart here, the least the contract allows.
PATIENCE = 180


def run(*command, **options):
    options = {"check": True, "stdout": subprocess.PIPE, "timeout": 300, **options}
    return subprocess.run(command, text=True, **options).stdout


def kubectl(*args, **options):
    return run("kubectl", *args, **options)


def get(kind, name=None, namespace=NAMESPACE):
    """The object, or the list's items; None when there is none."""
    args = ["get", kind, *([name] if name else []), "--ignore-not-found", "-o", "json"]
    out = kubectl("-n", namespace, *args)
    # kubectl prints nothing for an empty list either.
    found = json.loads(out) if out else None
    return found if name or not found else found["items"]


def the_secret():
    """What the agent keeps in its Secret, None when there is nothing yet."""
    data = (get("secret", AGENT) or {"data": {}})["data"]
    return base64.b64decode(data["secret"]).decode() if "secret" in data else None


def until(what, look, patience=PATIENCE):
    """look()'s first true answer."""
    end = time.monotonic() + patience
    while True:
        found = look()
        if found:
            return found
        assert time.monotonic() < end, f"{what}: not within {patience} seconds"
        time.sleep(1)


class World:
    """Our server, and what the agent has sent it."""

    def __init__(self, stub, directory, release):
        self.stub = stub
        [self.chart] = release.glob("*.tgz")
        self.manifest = release / "kubernetes.yaml"
        self.image = image_of(self.manifest.read_text(encoding="utf-8"))
        self.version = self.image.partition("@")[0].rpartition(":")[2]
        self.directory = directory
        self.address = gateway()
        self.url = f"https://{self.address}:{stub._server.server_address[1]}"
        self.ca = directory / "ca.crt"

    def calls(self):
        return [request["call"] for request in self.stub.requests]

    def enrolled(self):
        return self.calls().count("enroll")

    def push(self, what="a push", wanted=lambda body: True, patience=PATIENCE):
        """The next push that our server stored and of which wanted(body) is
        true; those of before the call do not count."""
        seen = len(self.stub.requests)

        def look():
            for request in self.stub.requests[seen:]:
                stored = request["answer"] == "collect_200_stored"
                if stored and wanted(request["body"]):
                    return request["body"]

        return until(what, look, patience)


def gateway():
    """This machine's, as the nodes see it."""
    config = "{{range .IPAM.Config}}{{.Gateway}} {{end}}"
    gateways = run("docker", "network", "inspect", "kind", "-f", config).split()
    return next(address for address in gateways if ":" not in address)


@contextlib.contextmanager
def our_server(release):
    for answer in kubernetes_stub.ANSWERS.values():
        if "config" in (answer["body"] or {}):
            answer["body"]["config"]["interval_seconds"] = 30
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        kubernetes_api.certificates(directory, gateway())
        stub = kubernetes_stub.KubernetesStub(key=KEY, host="0.0.0.0")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(directory / "server.pem")
        # Each connection makes its handshake on its own thread.
        stub._server.socket = tls.wrap_socket(
            stub._server.socket, server_side=True, do_handshake_on_connect=False
        )
        with stub:
            yield World(stub, directory, release)
        assert stub.refused == [], stub.refused


def agent_pods():
    """Those that Kubernetes is removing included."""
    return [
        pod
        for pod in get("pods") or []
        if pod["metadata"]["labels"].get("app.kubernetes.io/name") == AGENT
    ]


def the_pod():
    """The agent's, once it is the one that the Deployment asks for now: a change
    removes the pod before, then makes another."""

    def look():
        wanted = get("deployment", AGENT)
        status, pods = wanted["status"], agent_pods()
        if (
            status.get("observedGeneration") == wanted["metadata"]["generation"]
            and status.get("updatedReplicas") == 1
            and len(pods) == 1
            and "deletionTimestamp" not in pods[0]["metadata"]
        ):
            return pods[0]

    return until("the agent's pod", look)


def the_pod_waits(for_what):
    """Kubernetes says why it does not start this pod, in these words."""

    def look():
        pod = the_pod()
        waiting = [
            it["state"].get("waiting", {}).get("reason")
            for it in pod["status"].get("containerStatuses", [])
        ]
        return waiting == ["ContainerCreating"] and any(
            event["involvedObject"].get("uid") == pod["metadata"]["uid"]
            and event["reason"] == "FailedMount"
            and for_what in event["message"]
            for event in get("events") or []
        )

    until(for_what, look)


def another_address(world, uid, secret):
    """The secret kept for a server that has another address now: the agent sends
    nothing and stays, until the command of its log is run as it is written."""

    def beside():
        return base64.b64decode(get("secret", AGENT)["data"]["api-url"]).decode()

    now = beside()
    data = json.dumps({"stringData": {"api-url": "https://old.example.test"}})
    kubectl("-n", NAMESPACE, "patch", "secret", AGENT, "-p", data)
    kubectl("-n", NAMESPACE, "rollout", "restart", f"deployment/{AGENT}")
    kubectl("-n", NAMESPACE, "rollout", "status", f"deployment/{AGENT}")
    calls = world.calls()

    def look():
        said = kubectl("-n", NAMESPACE, "logs", f"deployment/{AGENT}")
        return re.findall(r"kubectl -n .*? -p '[^']*'", said)

    # A mounted file can be a minute and a half behind.
    [command] = until("the log's command", look, 180)
    assert world.calls() == calls, "it spoke to another server than the secret's"
    run(*shlex.split(command))
    assert beside() == now
    the_same_cluster(world, uid, secret, 1, 300)
    [status] = the_pod()["status"]["containerStatuses"]
    assert status["restartCount"] == 0


def helm(verb, world, wait=True, **values):
    values = {
        "enrollmentKey": KEY,
        "apiUrl": world.url,
        "apiCa": world.ca.read_text(),
        **values,
    }
    options = [
        f"--set-json={name}={json.dumps(value)}" for name, value in values.items()
    ]
    program = os.environ.get("HELM", "helm")
    args = [f"--namespace={NAMESPACE}", "--create-namespace"]
    said = run(
        program,
        *verb,
        AGENT,
        str(world.chart),
        *args,
        *(["--wait", "--timeout=180s"] if wait else []),
        *options,
    )
    for hidden in filter(None, (KEY, values["enrollmentKey"], the_secret())):
        coded = base64.b64encode(hidden.encode()).decode()
        assert hidden not in said and coded not in said, "Helm shows what it hides"
    return said


INSTALL = ["upgrade", "--install"]


def forget():
    """The namespace goes, and with it all the agent knew: each part starts
    without it."""
    kubectl("delete", "namespace", NAMESPACE, "--wait")


def _the_next_version(world):
    """What an upgrade that keeps the values gives: Helm then takes those of the
    chart that is installed, its image included, and none of the new one's."""
    repository = world.image.partition("@")[0].rpartition(":")[0]
    version, digest = "9.9.9", "sha256:" + "b" * 64
    directory = world.directory / version
    script = str(ROOT / "ci/kubernetes-chart.sh")
    run("sh", script, "release", repository, version, digest, str(directory))
    [chart] = directory.glob("*.tgz")
    program = os.environ.get("HELM", "helm")
    options = ["--reuse-values", "--dry-run=client", "-o", "json"]
    args = [AGENT, str(chart), f"--namespace={NAMESPACE}", *options]
    given = json.loads(run(program, "upgrade", *args))["manifest"]
    assert image_of(given) == f"{repository}:{version}@{digest}"
    address = base64.b64encode(world.url.encode()).decode()
    assert address in given, "it lost the values"


def uninstall():
    program = os.environ.get("HELM", "helm")
    run(program, "uninstall", AGENT, f"--namespace={NAMESPACE}", "--wait")
    until("the end of the agent", lambda: not agent_pods())


def the_same_cluster(world, uid, secret, enrolled, patience=PATIENCE):
    """The next push is of this cluster, with this secret and no other
    enrollment."""
    assert world.push(patience=patience)["cluster"]["uid"] == uid
    assert the_secret() == secret and world.enrolled() == enrolled


def measured(source, names):
    """Whether a push has the figures of these nodes, from there."""

    def look(body):
        items = body["nodes"]["items"]
        return {node["name"] for node in items} == names and all(
            node["usage"]["source"] == source and node["usage"]["memory_bytes"]
            for node in items
        )

    return look


# The parts


def part_helm(world, say):
    said = helm(["install"], world, clusterName="shop")
    assert "NOTES:" in said and GOES_ON not in said
    first = world.push("the first push")
    uid, secret = first["cluster"]["uid"], the_secret()
    assert uid == get("namespace", "kube-system")["metadata"]["uid"]
    assert secret in world.stub.secrets() and world.enrolled() == 1
    enroll = next(r["body"] for r in world.stub.requests if r["call"] == "enroll")
    assert enroll["cluster"]["name"] == "shop"
    assert first["agent"]["chart_version"] == world.version
    assert len(first["nodes"]["items"]) == len(get("nodes"))
    failed = {
        name: first[name]["error"]
        for name in kubernetes_stub.SECTIONS
        if first[name]["status"] != "ok"
    }
    assert failed == {}
    pod = the_pod()
    assert pod["spec"]["containers"][0]["image"] == world.image

    assert GOES_ON not in helm(INSTALL, world, clusterName="shop")
    the_same_cluster(world, uid, secret, 1)
    same = the_pod()
    assert same["metadata"]["uid"] == pod["metadata"]["uid"], "restarted for nothing"

    helm(INSTALL, world, clusterName="shop", resources={"limits": {"memory": "300Mi"}})
    the_same_cluster(world, uid, secret, 1)
    other = the_pod()
    assert other["metadata"]["uid"] != pod["metadata"]["uid"]
    _the_next_version(world)

    # Another key is not what an agent that has a secret needs.
    assert GOES_ON in helm(INSTALL, world, enrollmentKey="example-key-other")
    the_same_cluster(world, uid, secret, 1)

    uninstall()
    assert the_secret() == secret
    assert GOES_ON in helm(["install"], world)
    the_same_cluster(world, uid, secret, 1)

    # Without its secret, the agent enrolls again: the cluster is the same one.
    # The command that takes it away is the one that Helm's notes give.
    program = os.environ.get("HELM", "helm")
    said = run(program, "get", "notes", AGENT, f"--namespace={NAMESPACE}")
    [command] = re.findall(r"(?m)^ +(kubectl .* delete .*)$", said)
    uninstall()
    run(*command.split())
    assert get("secret", AGENT) is None

    # This time with a Secret of ours, which gets the key, then the address, once
    # the pod waits for them, and holds something else that the pod must not see.
    create = ["-n", NAMESPACE, "create", "secret", "generic", "shop-key"]
    kubectl(*create, "--from-literal=other=shop")
    ours = {"enrollmentKey": "", "apiUrl": "", "existingKeySecret": "shop-key"}
    helm(["install"], world, wait=False, **ours)
    the_pod_waits("references non-existent secret key: key")
    for fields, missing in (
        ({"apiUrl": world.url, "key": KEY}, "api-url"),  # a field misspelt
        ({"api-url": world.url}, None),
    ):
        assert world.enrolled() == 1, "it enrolled without a key and its address"
        data = json.dumps({"stringData": fields})
        kubectl("-n", NAMESPACE, "patch", "secret", "shop-key", "-p", data)
        if missing:
            the_pod_waits(f"references non-existent secret key: {missing}")
    assert world.push(patience=300)["cluster"]["uid"] == uid
    assert the_secret() != secret and world.enrolled() == 2
    look = (
        "import os; top = '/etc/fivenines/key/..data'; "
        "print(*(os.path.relpath(os.path.join(directory, name), top) "
        "for directory, _, names in os.walk(top) for name in names))"
    )
    pod = ["-n", NAMESPACE, "exec", f"deployment/{AGENT}", "--"]
    seen = kubectl(*pod, "python3.11", "-c", look).split()
    # Not `other`: the rest of that Secret is not the agent's to read.
    assert sorted(seen) == sorted([*KEY_FILES, "authority/api-url"])
    uninstall()
    forget()


def _the_keys_volume():
    pod = get("deployment", AGENT)["spec"]["template"]["spec"]
    [volume] = [it for it in pod["volumes"] if it["name"] == "key"]
    return volume


def _as_1_25_2(manifest):
    """This manifest, with the volume of the key as that version had it."""
    found = list(objects(manifest.read_text(encoding="utf-8")).values())
    [deployment] = [it for it in found if it["kind"] == "Deployment"]
    volumes = deployment["spec"]["template"]["spec"]["volumes"]
    [volume] = [it for it in volumes if it["name"] == "key"]
    fields = [{"key": name, "path": name} for name in ("key", "api-url")]
    del volume["projected"]
    volume["secret"] = {"secretName": "fivenines-key", "items": fields}
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": found})


def _what_both_secrets_hold():
    fields = {
        "fivenines-key": ("key", "api-url", "ca.crt"),
        AGENT: ("secret", "api-url"),
    }
    return [get("secret", name)["data"][it] for name in fields for it in fields[name]]


def part_manifest(world, say):
    def apply(*options):
        kubectl("apply", *options, "-f", str(world.manifest))

    # As the manifest says it.
    apply()
    the_pod_waits('secret "fivenines-key" not found')
    assert world.calls() == [], "it spoke without a key"
    literals = [f"--from-literal=api-url={world.url}", f"--from-literal=key={KEY}"]
    literals.append(f"--from-file=ca.crt={world.ca}")
    kubectl("-n", NAMESPACE, "create", "secret", "generic", "fivenines-key", *literals)
    # Kubernetes looks for a missing one less and less often, at worst every two
    # minutes.
    first = world.push("the first push", patience=300)
    uid = first["cluster"]["uid"]
    assert first["agent"]["chart_version"] is None
    secret = the_secret()
    assert secret in world.stub.secrets()

    # Over the manifest of 1.25.2, whose volume was that Secret itself, this one
    # changes the volume and nothing of what the two Secrets hold.
    kept = _what_both_secrets_hold()
    kubectl("apply", "-f", "-", input=_as_1_25_2(world.manifest))
    assert "secret" in _the_keys_volume()
    apply()
    assert "projected" in _the_keys_volume() and "secret" not in _the_keys_volume()
    assert _what_both_secrets_hold() == kept

    # A pod that restarts finds it: nothing was emptied, however it is applied.
    for options in ([], ["--server-side"], ["--server-side", "--force-conflicts"], []):
        apply(*options)
        assert the_secret() == secret
    # Written as our page does for a new one: with its server, in one command.
    data = json.dumps({"stringData": {"api-url": world.url, "secret": secret}})
    kubectl("-n", NAMESPACE, "patch", "secret", AGENT, "--type", "merge", "-p", data)
    kubectl("-n", NAMESPACE, "rollout", "restart", f"deployment/{AGENT}")
    kubectl("-n", NAMESPACE, "rollout", "status", f"deployment/{AGENT}")
    the_same_cluster(world, uid, secret, 1)
    another_address(world, uid, secret)

    kubectl("delete", "-f", str(world.manifest), "--wait")
    assert get("namespace", NAMESPACE) is None


def part_reading(world, say):
    # Without metrics-server, and with the certificates kubeadm leaves.
    helm(["install"], world)
    push = world.push()
    usage = {node["name"]: node["usage"] for node in push["nodes"]["items"]}
    assert {u["error"] for u in usage.values()} == {"tls_error"}, usage
    assert {u["source"] for u in usage.values()} == {None}, usage

    run("sh", str(ROOT / "ci/kubernetes-cluster.sh"), "metrics", timeout=600)

    names = {node["metadata"]["name"] for node in get("nodes")}
    figures = measured("metrics_api", names)
    push = world.push("figures from metrics-server", figures, 300)
    for node in push["nodes"]["items"]:
        assert node["usage"]["error"] == "tls_error"
        assert node["usage"]["disk_used_bytes"] is None

    helm(INSTALL, world, kubeletInsecureSkipVerify=True)
    push = world.push("figures from the kubelets", measured("kubelet", names))
    for node in push["nodes"]["items"]:
        assert node["usage"]["error"] is None and node["usage"]["disk_used_bytes"]
    assert any(pod["usage"] for pod in push["pods"]["items"])

    for node in push["nodes"]["items"]:
        for field, path, prefix in (
            ("machine_digest", "/etc/machine-id", MACHINE_PREFIX),
            ("boot_digest", "/proc/sys/kernel/random/boot_id", BOOT_PREFIX),
        ):
            # What the Linux agent reads on that machine.
            raw = run("docker", "exec", node["name"], "cat", path)
            assert node[field] == digest_of(raw.encode(), prefix), (node["name"], field)

    _what_the_token_opens()
    uninstall()
    forget()


def _what_the_token_opens():
    """Asked with the agent's own token, as anybody who took it would."""
    config = json.loads(
        kubectl("config", "view", "--minify", "--flatten", "--raw", "-o", "json")
    )
    cluster = config["clusters"][0]["cluster"]
    token = kubectl("-n", NAMESPACE, "create", "token", AGENT).strip()
    with tempfile.NamedTemporaryFile() as authority:
        authority.write(base64.b64decode(cluster["certificate-authority-data"]))
        authority.flush()

        def ask(verb, path):
            return requests.request(
                verb,
                cluster["server"] + path,
                headers={"Authorization": f"Bearer {token}"},
                verify=authority.name,
                timeout=30,
            ).status_code

        pod = the_pod()
        node, ours = pod["spec"]["nodeName"], f"/api/v1/namespaces/{NAMESPACE}"
        name = pod["metadata"]["name"]
        asked = {
            ("GET", "/api/v1/nodes"): 200,
            ("GET", "/api/v1/pods?limit=1"): 200,
            ("GET", "/api/v1/namespaces/kube-system"): 200,
            ("GET", "/api/v1/secrets"): 403,
            ("GET", f"{ours}/secrets"): 403,
            ("GET", f"{ours}/secrets/{AGENT}"): 403,
            ("GET", f"{ours}/secrets/fivenines-key"): 403,
            ("PATCH", f"{ours}/secrets/fivenines-key"): 403,
            ("GET", "/api/v1/configmaps"): 403,
            ("GET", "/api/v1/namespaces"): 403,
            ("GET", f"/api/v1/nodes/{node}/proxy/stats/summary"): 403,
            ("POST", f"{ours}/pods/{name}/exec?command=true&stdout=1"): 403,
            ("GET", f"{ours}/pods/{name}/log"): 403,
            ("DELETE", f"{ours}/pods/{name}"): 403,
        }
        found = {what: ask(*what) for what in asked}
    assert found == asked, {w: s for w, s in found.items() if s != asked[w]}


def _greedy(image):
    """A pod that takes more memory than it may, half a minute after its start,
    then runs. The agent's own image has the Python for it."""
    code = (
        "import os, time\n"
        "first = not os.path.exists('/run/x/done')\n"
        "open('/run/x/done', 'w').close()\n"
        "time.sleep(30)\n"
        "first and bytearray(200 << 20)\n"
        "time.sleep(3600)\n"
    )
    container = {
        "name": "greedy",
        "image": image,
        "command": ["python3.11", "-c", code],
        "resources": {"limits": {"memory": "64Mi"}},
        "volumeMounts": [{"name": "x", "mountPath": "/run/x"}],
        # What it printed goes with its end, for _explain().
        "terminationMessagePolicy": "FallbackToLogsOnError",
    }
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "greedy", "namespace": "default"},
        "spec": {
            "containers": [container],
            "volumes": [{"name": "x", "emptyDir": {}}],
            "securityContext": {"fsGroup": 65532},
        },
    }


def _killed(image, tries=4):
    """How Kubernetes tells the end of a container that it calls OOMKilled.

    containerd can miss that the memory ran out
    (https://github.com/containerd/containerd/issues/8893). Kubernetes then says
    "Error" with the same code, 137, and so does the agent: only another pod
    can be called OOMKilled."""

    def end():
        status = (get("pod", "greedy", "default") or {}).get("status", {})
        for container in status.get("containerStatuses", []):
            return container.get("lastState", {}).get("terminated")

    for again in range(tries):
        if again:
            kubectl("-n", "default", "delete", "pod", "greedy", "--grace-period=1")
        kubectl("apply", "-f", "-", input=json.dumps(_greedy(image)))
        ended = until("the end of greedy", end)
        assert ended["exitCode"] == 137, ended
        if ended["reason"] == "OOMKilled":
            return ended
        print("a kill that Kubernetes did not call OOMKilled:", ended, file=sys.stderr)
    # The last one stays, for _explain().
    raise AssertionError(f"{tries} kills, and none that Kubernetes calls OOMKilled")


def part_trouble(world, say):
    # Not on the node that goes.
    helm(["install"], world, nodeSelector={CONTROL_PLANE: ""})
    world.push()

    def row(body, section, name):
        rows = [row for row in body[section]["items"] if row["name"] == name]
        return rows[0] if rows else {}

    end = _killed(world.image)
    push = world.push(
        "the kill", lambda body: row(body, "pods", "greedy").get("last_oom")
    )
    pod = row(push, "pods", "greedy")
    assert pod["last_oom"] == {"container": "greedy", "finished_at": end["finishedAt"]}
    problem = pod["problem"]
    # Not ready again yet, or ready again.
    assert problem["code"] in ("crash_loop", "oom"), problem
    assert (problem["reason"], problem["exit_code"]) == ("OOMKilled", 137)
    assert problem["memory_limit_bytes"] == 64 << 20
    say(f"a kill for lack of memory at {end['finishedAt']}, sent at {push['sent_at']}")

    [lost] = [
        node["metadata"]["name"]
        for node in get("nodes")
        if CONTROL_PLANE not in node["metadata"]["labels"]
    ]
    stopped = time.time()
    run("docker", "stop", "-t", "1", lost)
    push = world.push(
        "the loss of the node",
        lambda body: row(body, "nodes", lost)["ready"] == "unknown",
    )
    node = row(push, "nodes", lost)
    assert node["ready_reason"] == "NodeStatusUnknown"
    assert node["usage"]["source"] is None and node["usage"]["error"]
    others = [n["ready"] for n in push["nodes"]["items"] if n["name"] != lost]
    assert others == ["true"]
    say(f"a node lost, sent {time.time() - stopped:.0f} seconds after")


PARTS = {
    "helm": part_helm,
    "manifest": part_manifest,
    "reading": part_reading,
    "trouble": part_trouble,
}


def _explain(world):
    """What a person would look at."""
    print("answers:", [r["answer"] for r in world.stub.requests], file=sys.stderr)
    for args in (
        ["get", "pods,events", "-o", "wide"],
        ["describe", "pods"],
        ["logs", f"deployment/{AGENT}", "--tail=200"],
        ["logs", f"deployment/{AGENT}", "--tail=50", "--previous"],
    ):
        kubectl("-n", NAMESPACE, *args, check=False, stdout=sys.stderr)
    # greedy, when it is there.
    kubectl("-n", "default", "describe", "pods", check=False, stdout=sys.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("part", choices=PARTS)
    parser.add_argument("--summary", default="/dev/null")
    args = parser.parse_args()
    said = []
    begin = time.monotonic()
    with our_server(args.directory) as world:
        try:
            PARTS[args.part](world, said.append)
        except BaseException:
            _explain(world)
            raise
    said.append(f"{args.part} passed in {time.monotonic() - begin:.0f} seconds")
    version = json.loads(kubectl("version", "-o", "json"))["serverVersion"][
        "gitVersion"
    ]
    lines = [f"Kubernetes {version}: {line}" for line in said]
    print("\n".join(lines))
    with open(args.summary, "a", encoding="utf-8") as summary:
        summary.write("\n\n".join(lines) + "\n\n")


if __name__ == "__main__":
    main()
