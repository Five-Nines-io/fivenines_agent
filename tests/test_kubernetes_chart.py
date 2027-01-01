"""What a person installs in a cluster: kubernetes/manifest.yaml, which
ci/kubernetes-chart.sh makes from the chart (kubernetes/chart/).

These tests read the manifest, so they need neither Helm nor a cluster. CI
checks that the manifest is what the chart gives, then tests/kubernetes_chart.py
tries the chart's values and tests/kubernetes_install.py installs both on real
clusters.
"""

import base64
import json
import os
import re
import stat
import subprocess
import tomllib
from pathlib import Path, PurePosixPath

import pytest
import yaml

from fivenines_agent.cluster import settings, vault

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "kubernetes/manifest.yaml"
CONTRACT = ROOT / "docs/kubernetes-contract.md"
NAMESPACE = "fivenines"
AGENT = "fivenines-agent"
LINUX = {"kubernetes.io/os": "linux"}
# Those that the image is made for.
ARCHITECTURES = {
    "nodeAffinity": {
        "requiredDuringSchedulingIgnoredDuringExecution": {
            "nodeSelectorTerms": [
                {
                    "matchExpressions": [
                        {
                            "key": "kubernetes.io/arch",
                            "operator": "In",
                            "values": ["amd64", "arm64"],
                        }
                    ]
                }
            ]
        }
    }
}
OURS = "https://monitoring.example.com"
FIVENINES = "https://api.fivenines.io"
# What the pod sees of the Secret that holds the key, in this test and, on a real
# cluster, in tests/kubernetes_install.py. The rest is not the agent's to read.
KEY_FILES = ["api-url", "key"]


def key_sources(name):
    """Those two, which the pod waits for, and the authority of a server of a
    person's own, which it does not, with the address of that server."""
    fields = [{"key": field, "path": field} for field in ("key", "api-url")]
    authority = [
        {"key": field, "path": f"authority/{field}"} for field in ("ca.crt", "api-url")
    ]
    return [
        {"secret": {"name": name, "items": fields}},
        {"secret": {"name": name, "optional": True, "items": authority}},
    ]


MARK = {vault.MARK: base64.b64encode(vault.MARKED.encode()).decode()}


def objects(text):
    """{(kind, name): object}, each one once."""
    found = [item for item in yaml.safe_load_all(text) if item]
    by_name = {(item["kind"], item["metadata"]["name"]): item for item in found}
    assert len(by_name) == len(found)
    return by_name


def image_of(text):
    """The image that the objects of `text` run."""
    [agent] = objects(text)["Deployment", AGENT]["spec"]["template"]["spec"][
        "containers"
    ]
    return agent["image"]


@pytest.fixture(scope="module")
def manifest():
    return objects(MANIFEST.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def pod(manifest):
    return manifest["Deployment", AGENT]["spec"]["template"]["spec"]


def document_rights():
    """The rules of section 6 of the document."""
    section = CONTRACT.read_text(encoding="utf-8").partition("\n## 6. ")[2]
    return yaml.safe_load(re.search(r"```yaml\n(.*?)```", section, re.S)[1])


def flat(rules):
    """{(group, resource, name or None, verb)}, whatever the rules' order."""
    found = set()
    for rule in rules:
        assert rule.keys() <= {"apiGroups", "resources", "resourceNames", "verbs"}
        names = rule.get("resourceNames", [None])
        assert names, "an empty list of names is every name"
        found |= {
            (group, resource, name, verb)
            for group in rule["apiGroups"]
            for resource in rule["resources"]
            for name in names
            for verb in rule["verbs"]
        }
    return found


def test_the_agent_may_read_what_the_document_says_and_nothing_else(manifest):
    allowed = flat(manifest["ClusterRole", AGENT]["rules"])
    assert allowed == flat(document_rights())
    assert {verb for *_, verb in allowed} == {"get", "list"}
    resources = {resource for _, resource, *_ in allowed}
    assert not resources & {"*", "secrets", "configmaps", "nodes/proxy", "pods/exec"}


def test_it_may_write_its_own_secret_and_nothing_else(manifest):
    role = manifest["Role", AGENT]
    assert flat(role["rules"]) == {("", "secrets", AGENT, "patch")}
    assert role["metadata"]["namespace"] == NAMESPACE


def test_nobody_else_gets_these_rights_and_the_agent_gets_no_others(manifest):
    account = {"kind": "ServiceAccount", "name": AGENT, "namespace": NAMESPACE}
    for binding, role in (
        ("ClusterRoleBinding", "ClusterRole"),
        ("RoleBinding", "Role"),
    ):
        bound = manifest[binding, AGENT]
        assert bound["subjects"] == [account]
        group = "rbac.authorization.k8s.io"
        assert bound["roleRef"] == {"apiGroup": group, "kind": role, "name": AGENT}
    kinds = "ServiceAccount ClusterRole ClusterRoleBinding Role RoleBinding"
    assert set(manifest) == {
        ("Namespace", NAMESPACE),
        *((kind, AGENT) for kind in [*kinds.split(), "Secret", "Deployment"]),
    }
    for (kind, _), item in manifest.items():
        namespace = item["metadata"].get("namespace")
        everywhere = kind == "Namespace" or kind.startswith("Cluster")
        assert namespace == (None if everywhere else NAMESPACE), kind


def test_an_apply_never_carries_what_the_agent_wrote(manifest):
    """It puts back each field it carries: an empty `secret` would erase the
    cluster's, each time."""
    secret = manifest["Secret", AGENT]
    assert secret["data"] == MARK and "stringData" not in secret
    assert "annotations" not in secret["metadata"]


def test_there_is_one_agent_and_never_two_at_once(manifest):
    spec = manifest["Deployment", AGENT]["spec"]
    assert (spec["replicas"], spec["strategy"]) == (1, {"type": "Recreate"})
    labels = spec["template"]["metadata"]["labels"]
    # Kubernetes refuses to change a selector: a version in it would stop the
    # next upgrade.
    assert spec["selector"]["matchLabels"] == labels
    assert labels == {"app.kubernetes.io/name": AGENT}


def test_the_pod_has_no_more_than_it_needs(pod):
    [agent] = pod["containers"]
    assert not {"ports", "command", "args", "envFrom"} & agent.keys()
    assert not {"hostNetwork", "hostPID", "hostIPC", "initContainers"} & pod.keys()
    assert pod["serviceAccountName"] == AGENT
    # A Service called "api" would otherwise put variables in its environment.
    assert pod["enableServiceLinks"] is False
    # What the "restricted" Pod Security Standard asks for.
    assert pod["securityContext"] == {
        "fsGroup": 65532,
        "runAsNonRoot": True,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    assert agent["securityContext"] == {
        "allowPrivilegeEscalation": False,
        "capabilities": {"drop": ["ALL"]},
        "readOnlyRootFilesystem": True,
    }
    assert agent["resources"]["limits"] == {"memory": "256Mi"}
    control_plane = "node-role.kubernetes.io/control-plane"
    assert control_plane in {taint["key"] for taint in pod["tolerations"]}


def test_the_pod_waits_for_two_fields_of_the_keys_secret(pod):
    [key] = [it["projected"] for it in pod["volumes"] if it["name"] == "key"]
    assert key == {"sources": key_sources("fivenines-key")}
    waited = [it["secret"] for it in key["sources"] if not it["secret"].get("optional")]
    assert sorted(i["path"] for it in waited for i in it["items"]) == KEY_FILES


def test_the_agent_leaves_a_dead_node_soon(pod):
    """Kubernetes waits 300 seconds unless the pod says how long, and by then the
    whole cluster reads as silent. In the manifest, and in the chart's settings."""
    values = yaml.safe_load((ROOT / "kubernetes/chart/values.yaml").read_text())
    for tolerations in (pod["tolerations"], values["tolerations"]):
        leaves = {
            taint["key"]: (taint["operator"], taint["tolerationSeconds"])
            for taint in tolerations
            if taint["effect"] == "NoExecute"
        }
        assert leaves == {
            "node.kubernetes.io/not-ready": ("Exists", 30),
            "node.kubernetes.io/unreachable": ("Exists", 30),
        }


def test_the_pod_goes_where_its_image_runs(pod):
    """Both, since a Windows node is amd64 too."""
    assert (pod["nodeSelector"], pod["affinity"]) == (LINUX, ARCHITECTURES)
    text = (ROOT / "ci/kubernetes_image.py").read_text(encoding="utf-8")
    [made] = re.findall(r"(?m)^ARCHITECTURES = (\(.*\))$", text)
    [term] = ARCHITECTURES["nodeAffinity"][
        "requiredDuringSchedulingIgnoredDuringExecution"
    ]["nodeSelectorTerms"]
    assert json.dumps(term["matchExpressions"][0]["values"]) == f"[{made[1:-1]}]"


def test_no_text_says_to_delete_a_namespace_without_a_word_of_warning():
    """It may hold what is not the agent's."""
    chart = ROOT / "kubernetes/chart"
    for path in (*chart.rglob("*"), MANIFEST, ROOT / "ci/kubernetes-chart.sh"):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            assert not re.search(r"delete (the )?(namespace|ns)\b", text), path
    readme = " ".join((chart / "README.md").read_text(encoding="utf-8").split())
    assert "The namespace stays. Delete it only if it holds nothing else:" in readme
    text = MANIFEST.read_text(encoding="utf-8").partition("\n---\n")[0]
    assert text.endswith(
        "Remove everything: kubectl delete -f FILE\n"
        '# That deletes the namespace "fivenines" with everything in it, what is not the\n'
        "# agent's included."
    )


def _words(path):
    """Its text on one line, without the marks of a comment."""
    text = (ROOT / path).read_text(encoding="utf-8")
    return " ".join(re.sub(r"(?m)^ *#+ ", "", text).split())


def test_the_schema_refuses_no_secret_by_a_pattern():
    """Helm repeats the value that one refuses: the templates refuse these, in
    words. tests/kubernetes_chart.py looks at what each command says."""
    text = (ROOT / "kubernetes/chart/values.schema.json").read_text(encoding="utf-8")
    fields = json.loads(text)["properties"]
    for name in ("enrollmentKey", "apiCa", "httpsProxy", "apiUrl"):
        assert fields[name] == {"type": "string"}, name
    assert (
        text.count('"pattern"') == 1
        and "pattern" in fields["image"]["properties"]["digest"]
    )


def test_what_an_unverified_kubelet_opens_is_said_where_it_is_chosen():
    """As the document says it, at the end of 4.1."""
    end = "read or change the Secret that keeps the cluster's secret"
    assert end in _words("docs/kubernetes-contract.md")
    for name in ("values.yaml", "README.md", "templates/NOTES.txt"):
        said = _words(f"kubernetes/chart/{name}")
        assert "to whatever answers at a node's address" in said, name
        assert "the environment variables written in them" in said, name
        assert end in said, name


def test_where_the_enrollment_key_stays_is_said():
    for path in (
        "kubernetes/chart/values.yaml",
        "kubernetes/chart/README.md",
        "kubernetes/manifest.yaml",
    ):
        said = _words(path)
        assert "used once" not in said, path
        assert "stays valid" in said, path
        # Our pages give the organization's own key: revoked, no server enrolls
        # with it any more either.
        assert "the one that your servers enroll with too." in said, path
        # In the same sentence, when, and what it then costs.
        [sentence] = re.findall(r"[^.]*\b[Rr]evoke\b[^.]*\.", said)
        assert "only when nothing else is to enroll with it" in sentence, path
        assert "that loses its Secret then needs a new key" in sentence, path
    readme = _words("kubernetes/chart/README.md")
    assert "`existingKeySecret` keeps it out of Helm." in readme


def test_a_proxys_password_is_not_for_the_command_line():
    """The advice of a proxy without one comes first."""
    for name in ("values.yaml", "README.md"):
        said = _words(f"kubernetes/chart/{name}")
        assert (
            "rather a proxy without a password. Give a password in a file, with "
        ) in said, name
        assert "Helm repeats a command line that it cannot read." in said, name


def test_the_oldest_helm_the_readme_accepts_is_tried():
    readme = _words("kubernetes/chart/README.md")
    oldest = re.search(r"Helm (3\.\d+) or later", readme)[1]
    # Right after the first command.
    assert readme.index("or later") < readme.index("helm uninstall")
    chart = INSTALL.read_text(encoding="utf-8").partition("\n  cluster:")[0]
    tried = re.search(r"for version in (.*); do", chart)[1].split()
    assert tried[0] == f"v{oldest}.0"


def test_the_readme_checks_the_chart_as_it_is_attested():
    """By the workflow that makes it, from the release's own tag."""
    readme = _words("kubernetes/chart/README.md").replace("\\ ", "")
    named = re.findall(r"oci://([^\s:]+)", readme)
    [command] = re.findall(
        r"gh attestation verify .*?--deny-self-hosted-runners", readme
    )
    name = "build-release.yml"
    release = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
    job = yaml.safe_load(release)["jobs"]["publish-kubernetes-chart"]
    address = job["env"]["CHART"]
    # Installed, upgraded, checked.
    assert named == [address] * 3
    [attest] = [s for s in job["steps"] if "/attest@" in s.get("uses", "")]
    assert attest["with"]["subject-name"] == "${{ env.CHART }}"
    assert command == (
        f"gh attestation verify oci://{address}:VERSION "
        "--repo Five-Nines-io/fivenines_agent --signer-workflow "
        f"Five-Nines-io/fivenines_agent/.github/workflows/{name} "
        "--source-ref refs/tags/vVERSION --deny-self-hosted-runners"
    )


def test_what_the_agent_reads_and_writes_is_where_it_looks(pod, monkeypatch, tmp_path):
    """The settings the program makes of this pod's environment."""
    [agent] = pod["containers"]
    environ = {variable["name"]: variable for variable in agent["env"]}
    # The others are left out rather than empty: an empty one is refused.
    assert set(environ) == {"NODE_NAME", "API_URL"}
    node = {"fieldRef": {"apiVersion": "v1", "fieldPath": "spec.nodeName"}}
    assert environ["NODE_NAME"]["valueFrom"] == node
    for name in (
        "API_URL",
        "API_CA_FILE",
        "CHART_VERSION",
        "CLUSTER_NAME",
        "KEY_FILE",
        "KUBELET_INSECURE_SKIP_VERIFY",
        "LIVENESS_FILE",
        "SECRET_DIR",
        "SECRET_NAME",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("API_URL", OURS)
    (tmp_path / "namespace").write_text(NAMESPACE)
    monkeypatch.setenv("SERVICE_ACCOUNT_DIR", str(tmp_path))
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "192.0.2.1")
    monkeypatch.setenv("NODE_NAME", "shop-1")
    found = settings.from_env()

    volumes = {volume.pop("name"): volume for volume in map(dict, pod["volumes"])}
    mounts = {
        mount["mountPath"]: (volumes[mount["name"]], mount.get("readOnly", False))
        for mount in agent["volumeMounts"]
    }
    assert mounts == {
        str(PurePosixPath(found.key_file).parent): (
            # Not what else a person keeps in it.
            {"projected": {"sources": key_sources("fivenines-key")}},
            True,
        ),
        found.secret_dir: ({"secret": {"secretName": found.secret_name}}, True),
        str(PurePosixPath(found.liveness_file).parent): (
            {"emptyDir": {"sizeLimit": "1Mi"}},
            False,
        ),
    }
    directory, authority = settings.AUTHORITY
    named = [PurePosixPath(found.key_file).name, vault.ADDRESS]
    named += [f"{directory}/{authority}", f"{directory}/{vault.ADDRESS}"]
    sources = key_sources("fivenines-key")
    assert named == [i["path"] for it in sources for i in it["secret"]["items"]]
    assert found.secret_name == AGENT
    assert found.verify_kubelets is True
    # The contract: null when no chart installed the agent.
    assert found.chart_version is None


def test_a_healthy_agent_is_not_restarted(pod):
    [agent] = pod["containers"]
    probe = agent["livenessProbe"]
    command = ["python3.11", "-m", "fivenines_agent.cluster.alive"]
    assert probe["exec"]["command"] == command
    assert probe["periodSeconds"] == 30 and probe["failureThreshold"] >= 3
    # A slow machine takes its time to start Python.
    assert probe["timeoutSeconds"] >= 10


def test_the_image_and_the_chart_have_one_version(pod):
    [agent] = pod["containers"]
    version = agent["image"].rpartition(":")[2]
    chart = yaml.safe_load((ROOT / "kubernetes/chart/Chart.yaml").read_text())
    # The release writes its own: this one names no image.
    assert version == chart["version"] == chart["appVersion"] == "0.0.0"


def test_the_image_has_its_address_in_one_place():
    chart = ROOT / "kubernetes/chart"
    values = yaml.safe_load((chart / "values.yaml").read_text(encoding="utf-8"))
    address = values["image"]["repository"]
    named = {
        path.name
        for path in chart.rglob("*")
        if path.is_file() and address in path.read_text(encoding="utf-8")
    }
    # The README copies it elsewhere: it falls behind here, not unseen.
    assert named == {"values.yaml", "README.md"}


def test_the_manifest_holds_all_but_the_key_and_says_how_to_make_it(manifest, pod):
    text = MANIFEST.read_text(encoding="utf-8")
    names = set(re.findall(r"fivenines-[a-z]+", json.dumps(pod["volumes"])))
    held = {name for kind, name in manifest if kind == "Secret"}
    assert names - held == {"fivenines-key"}
    [apply] = re.findall(r"(?m)^#   (kubectl .*)$", text)
    assert apply == (
        "kubectl apply -f FILE && kubectl -n fivenines create secret generic "
        f"fivenines-key --from-literal=api-url={FIVENINES} --from-literal=key=KEY"
    )
    assert text.index("kind: Namespace") < text.index('namespace: "fivenines"\n')


def test_the_pod_does_not_start_before_it_knows_its_address(pod):
    """One that starts without it, or with one of another version of the Secret,
    gives the key to a server that is not its own. So the address is beside the
    key, in the Secret that the pod waits for, both fields are read at once, and
    it is written nowhere else."""
    [agent] = pod["containers"]
    [url] = [v for v in agent["env"] if v["name"] == "API_URL"]
    said = {"name": "fivenines-key", "key": "api-url"}
    assert url == {"name": "API_URL", "valueFrom": {"secretKeyRef": said}}
    [volume] = [v["projected"] for v in pod["volumes"] if v["name"] == "key"]
    waited = volume["sources"][0]["secret"]
    assert [it["key"] for it in waited["items"]] == ["key", "api-url"]
    assert "optional" not in waited
    # The other Secret is the agent's own.
    named = re.findall(r'"(?:secretName|name)": "(fivenines-[^"]+)"', json.dumps(pod))
    assert sorted(named) == [AGENT, *["fivenines-key"] * 3]
    for path in (MANIFEST, *(ROOT / "kubernetes/chart").rglob("*")):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            assert not re.search(r"\bset env\b", text), path


def test_the_first_command_gives_the_address_with_the_key():
    """Whatever the server is, before the first pod."""
    readme = _words("kubernetes/chart/README.md").replace("\\ ", "")
    install = re.findall(r"helm install .*?enrollmentKey=KEY", readme)
    assert [f"--set apiUrl={FIVENINES} --set " in it for it in install] == [True]
    assert f"--from-literal=api-url={FIVENINES} --from-literal=key=KEY" in readme


def test_what_a_person_sees_without_the_key_s_secret_is_said():
    readme = _words("kubernetes/chart/README.md")
    for seen in ("`ContainerCreating`", "`FailedMount`", '`secret "fivenines-key" not'):
        assert seen in readme


# What installs it on a real cluster in CI

CLUSTER = ROOT / "ci/kubernetes-cluster.sh"
INSTALL = ROOT / ".github/workflows/kubernetes-install.yml"
posix = pytest.mark.skipif(os.name != "posix", reason="a shell script")
# Notes each call, and fails those that $DOWN names. curl writes another file
# than the one that is pinned.
TOOL = """#!/bin/sh
echo "${0##*/} $*" >> "$LOG"
case "${0##*/} $*" in *"${DOWN:-nothing is down}"*) exit 1 ;; esac
case "$*" in *"--config -"* | *"exec -i"*) cat ;; "get nodes"*) echo "${NODES-}" ;; esac
while [ $# -gt 0 ]; do
  [ "$1" = -o ] && echo another > "$2"
  shift
done
"""


def _cluster(tmp_path, *args, **environ):
    """(exit status, output, the calls made to the tools)"""
    for name in ("docker", "kind", "kubectl", "curl"):
        tool = tmp_path / name
        tool.write_text(TOOL)
        tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
    log = tmp_path / "log"
    log.write_text("")
    path = f"{tmp_path}{os.pathsep}{os.environ['PATH']}"
    done = subprocess.run(
        ["sh", str(CLUSTER), *args],
        capture_output=True,
        text=True,
        timeout=60,
        env={"PATH": path, "LOG": str(log), "PAUSES": "0 0", **environ},
    )
    return done.returncode, done.stdout + done.stderr, log.read_text().splitlines()


@posix
def test_the_nodes_pull_what_a_customers_would(tmp_path):
    """The image under its real name, by its digest, out of a registry that
    stands for ghcr.io: never the one that is already published."""
    status, out, calls = _cluster(tmp_path, "create", "1.37", NODES="one two")
    assert status == 0, out
    pull, create, connect, nodes, *each = calls
    node = re.fullmatch(
        r"docker pull -q (kindest/node:v1\.37\.\d+@sha256:\w{64})", pull
    )[1]
    assert f"--image {node} " in create
    config, *hosts = re.split(r"(?m)^(?=server = )", out)
    assert yaml.safe_load(config)["nodes"] == [
        {"role": "control-plane"},
        {"role": "worker"},
    ]
    registry = "kubernetes-image-registry"
    script = (ROOT / "ci/kubernetes-image.sh").read_text(encoding="utf-8")
    assert f"--name {registry} " in script
    assert connect == f"docker network connect kind {registry}"
    assert nodes == "kind get nodes --name fivenines"
    file = "/etc/containerd/certs.d/ghcr.io/hosts.toml"
    for name, call in zip(("one", "two"), each, strict=True):
        assert call.startswith(f"docker exec -i {name} ") and call.endswith(f"> {file}")
    # Without "server", containerd would ask ghcr.io what this one has not.
    address = f"http://{registry}:5000"
    assert [tomllib.loads(host) for host in hosts] == 2 * [
        {
            "server": address,
            "host": {address: {"capabilities": ["pull", "resolve"]}},
        }
    ]


@posix
def test_the_nodes_image_has_a_second_source(tmp_path):
    down = {"DOWN": "pull -q kindest"}
    status, _out, calls = _cluster(tmp_path, "create", "1.36", **down)
    assert status == 0 and "--image mirror.gcr.io/kindest/node:v1.36." in calls[2]
    status, out, calls = _cluster(tmp_path, "create", "1.36", DOWN="pull")
    assert status == 1 and len(calls) == 6 and "run the job again" in out


@posix
@pytest.mark.parametrize("args", [("helm", "v4.3.3", "helm"), ("metrics",)])
def test_a_download_that_is_not_the_pinned_one_is_refused(tmp_path, args):
    status, out, calls = _cluster(tmp_path, *args)
    assert status == 1 and "is not the file that was pinned" in out
    assert [call.split()[0] for call in calls] == ["curl"]
    status, out, calls = _cluster(tmp_path, *args, DOWN="curl")
    assert status == 1 and len(calls) == 3 and "run the job again" in out


@posix
@pytest.mark.parametrize(
    "args, status",
    [
        ((), 2),
        (("else",), 2),
        (("create",), 2),
        (("create", "1.2"), 1),
        (("helm", "v9", "x"), 1),
    ],
)
def test_the_cluster_script_does_nothing_it_was_not_asked(tmp_path, args, status):
    assert _cluster(tmp_path, *args)[::2] == (status, [])


def test_every_part_runs_on_every_cluster():
    text = INSTALL.read_text(encoding="utf-8")
    jobs = yaml.safe_load(text)["jobs"]
    source = (ROOT / "tests/kubernetes_install.py").read_text(encoding="utf-8")
    matrix = jobs["cluster"]["strategy"]["matrix"]
    assert matrix["part"] == re.findall(r"(?m)^def part_(\w+)", source)
    assert set(matrix) == {"version", "part"}
    # Every one for a release, once a week and by hand, else the newest alone.
    every, fewer = map(json.loads, re.findall(r"'(\[.*?\])'", matrix["version"]))
    assert matrix["version"] == (
        "${{ fromJSON((startsWith(github.ref, 'refs/tags/') || "
        "github.event_name == 'schedule' || "
        "github.event_name == 'workflow_dispatch') && "
        f"'{json.dumps(every)}' || '{json.dumps(fewer)}') }}}}"
    )
    script = CLUSTER.read_text(encoding="utf-8")
    known = re.findall(
        r"(?m)^ +(1\.\d+)\) node=v\1\.\d+@sha256:[0-9a-f]{64} ;;$", script
    )
    assert known == every and every[0] == max(every) and fewer == every[:1]
    last = jobs["cluster"]["steps"][-1]["run"]
    assert ' tests.kubernetes_install install "$PART" ' in last
    for version in re.findall(r"v[34]\.\d+\.\d+", text.split("HELM_VERSION:")[1]):
        assert f"{version}) digest=" in script
    for job in jobs.values():
        assert "if" not in job and "continue-on-error" not in job
        for step in job["steps"]:
            assert "if" not in step and "continue-on-error" not in step
            # A command that fails is not hidden by the one it is piped to.
            piped = re.search(r"\| tee ", step.get("run", ""))
            assert not piped or step["shell"] == "bash", step["name"]


def test_the_clusters_run_the_image_of_this_run():
    steps = {step["name"]: step for step in _cluster_steps()}
    [taken] = [
        step["with"] for step in steps.values() if "path" in step.get("with", {})
    ]
    assert taken == {
        "pattern": "kubernetes-image-*",
        "merge-multiple": True,
        "path": "image",
    }
    publish = steps["Publish the image, then package the chart and the manifest"]["run"]
    # Its address is the chart's, and its digest what the registry was given.
    assert "s/^  repository: //p' kubernetes/chart/values.yaml" in publish
    assert "here=localhost:5000/${image#ghcr.io/}\n" in publish
    assert 'publish "$here" "$version" image/amd64.tar image/arm64.tar' in publish
    assert 'release "$image" "$version" "$digest" install\n' in publish
    assert "kind load" not in CLUSTER.read_text(encoding="utf-8")


def _cluster_steps():
    text = INSTALL.read_text(encoding="utf-8")
    return yaml.safe_load(text)["jobs"]["cluster"]["steps"]


def test_the_charts_publication_is_tried_on_a_registry_of_its_own():
    text = INSTALL.read_text(encoding="utf-8")
    step = text.split("- name: Publish the chart twice")[1].split("\n  cluster:")[0]
    assert "NAME: localhost:5000/charts/fivenines-agent\n" in step
    assert step.count('publish-chart "$NAME" 1.2.3 ') == 3
    # The third time, with other bytes, it has to refuse.
    assert re.search(
        r"if python3 .* publish-chart .*; then\n.*\n +exit 1\n +fi\n", step
    )
    assert "grep 'is already published' third\n" in step
    assert 'pull "oci://$NAME"' in step and step.count("cmp ") == 2


def test_the_install_workflow_pins_its_actions_and_can_write_nothing():
    text = INSTALL.read_text(encoding="utf-8")
    for action in re.findall(r"uses: (.*)", text):
        assert re.fullmatch(r"[\w/-]+@[0-9a-f]{40} # v[\d.]+", action), action
    assert text.count("actions/checkout@") == text.count("persist-credentials: false")
    workflow = yaml.safe_load(text)
    assert workflow["permissions"] == {"contents": "read"}
    assert "secrets" not in text
    assert all("permissions" not in job for job in workflow["jobs"].values())
