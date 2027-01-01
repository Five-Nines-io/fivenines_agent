"""What the chart (kubernetes/chart/) gives for the values a person can set:

    HELM=helm python -m tests.kubernetes_chart

It needs Helm and no cluster, so it is not a test pytest collects; the job
"chart" of .github/workflows/kubernetes-install.yml runs it with each Helm that
the chart's README accepts.
What the chart gives by default is the manifest, which
tests/test_kubernetes_chart.py reads.
"""

import base64
import concurrent.futures
import contextlib
import http.server
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import yaml

from tests.test_kubernetes_chart import (
    AGENT,
    ARCHITECTURES,
    LINUX,
    MARK,
    OURS,
    ROOT,
    image_of,
    key_sources,
    objects,
)

CHART = str(ROOT / "kubernetes/chart")
KEY = "example-key"
# What no answer of Helm may hold, in a text or as a number: of six digits, since
# Helm writes a longer one as 7.351735e+06, which no search for it would find.
PLANTED = "planted7351"
NUMBER = 735173
# What "--debug" of the last Helm 3 writes on its lines. Its nanoseconds are any
# digits, NUMBER's too now and then.
TIME = re.compile(
    r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)? [+-]\d{4} [A-Z\d+-]+ m=[+-]\d+\.\d+ "
)
DIGEST = "sha256:" + "0123456789abcdef" * 4
GOES_ON = "goes on with it and does not use the enrollment key"
# What an install needs.
GIVEN = {"enrollmentKey": KEY, "apiUrl": "https://api.fivenines.io"}
PEM = "-----BEGIN CERTIFICATE-----\nZXhhbXBsZQ==\n-----END CERTIFICATE-----\n"


def helm(*args, environ=None, **values):
    """Its answer. A value is given as JSON, so with its own type."""
    options = [
        f"--set-json={name}={json.dumps(value)}" for name, value in values.items()
    ]
    program = os.environ.get("HELM", "helm")
    return subprocess.run(
        [program, *args, *options],
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, **(environ or {})},
    )


class _Api(http.server.BaseHTTPRequestHandler):
    """Enough of a cluster for Helm to read a chart: it holds nothing and takes
    nothing."""

    KNOWN = {
        "/version": {"major": "1", "minor": "37", "gitVersion": "v1.37.0"},
        "/api": {"kind": "APIVersions", "versions": ["v1"]},
        "/apis": {"kind": "APIGroupList", "groups": []},
        "/api/v1": {"kind": "APIResourceList", "groupVersion": "v1", "resources": []},
    }

    def do_GET(self):
        answer = self.KNOWN.get(self.path.partition("?")[0])
        body = json.dumps(answer or {"kind": "Status", "code": 404}).encode()
        self.send_response(200 if answer else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@contextlib.contextmanager
def installed(**values):
    """The environment in which Helm finds the chart installed with these
    values, as the release "fivenines-agent" of the namespace "shop"."""
    with (
        http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Api) as api,
        tempfile.TemporaryDirectory() as directory,
    ):
        threading.Thread(target=api.serve_forever, daemon=True).start()
        history = Path(directory) / "history"
        history.write_text("[]")
        environ = {
            "HELM_DRIVER": "memory",
            "HELM_MEMORY_DRIVER_DATA": str(history),
            "HELM_KUBEAPISERVER": f"http://127.0.0.1:{api.server_port}",
            "HELM_NAMESPACE": "shop",
        }
        dry = ["--dry-run=client", "--output=json"]
        done = helm("install", AGENT, CHART, *dry, environ=environ, **values)
        assert done.returncode == 0, done.stderr
        release = json.loads(done.stdout)
        # Not a dry run any more, of which "helm status" shows the objects.
        release["info"].update(status="deployed", description="Install complete")
        history.write_text(json.dumps([release]))
        yield environ
        api.shutdown()


def render(namespace="fivenines", **values):
    """The objects these values give, the default ones with a key."""
    done = helm("template", AGENT, CHART, f"--namespace={namespace}", **values)
    assert done.returncode == 0, done.stderr
    return objects(done.stdout)


def refused(**values):
    """Why the chart does not take them."""
    done = helm("template", AGENT, CHART, **values)
    assert done.returncode != 0, values
    return done.stderr


def check_the_names_are_not_the_release_s():
    """So Helm refuses a second one in the same cluster."""
    own = {**GIVEN, "apiCa": PEM}
    done = helm("template", "another", CHART, "--namespace=fivenines", **own)
    assert done.returncode == 0, done.stderr
    assert objects(done.stdout).keys() == render(**own).keys()


def check_the_manifest_is_compared():
    """tests/test_kubernetes_chart.py reads the manifest for the chart."""
    with tempfile.TemporaryDirectory() as directory:
        for name in ("ci/kubernetes-chart.sh", "kubernetes"):
            copy = shutil.copytree if (ROOT / name).is_dir() else shutil.copy
            (Path(directory) / name).parent.mkdir(exist_ok=True)
            copy(ROOT / name, Path(directory) / name)
        check = ["sh", f"{directory}/ci/kubernetes-chart.sh", "check"]
        assert subprocess.run(check, capture_output=True).returncode == 0
        rights = Path(directory) / "kubernetes/chart/templates/rights.yaml"
        said = rights.read_text(encoding="utf-8")
        rights.write_text(said.replace("pods", "secrets", 1), encoding="utf-8")
        done = subprocess.run(check, capture_output=True, text=True)
        assert done.returncode == 1 and "is not what the chart gives" in done.stdout


def pod_of(found):
    return found["Deployment", AGENT]["spec"]["template"]["spec"]


def environ_of(found):
    [agent] = pod_of(found)["containers"]
    return {v["name"]: v.get("value") for v in agent["env"] if v["name"] != "NODE_NAME"}


def key_secret_of(found):
    """The Secret that holds the key, which the pod reads whole or not at all."""
    sources = pod_of(found)["volumes"][0]["projected"]["sources"]
    name = sources[0]["secret"]["name"]
    assert sources == key_sources(name)
    return name


def address_of(found):
    """The address the agent reports to. It is nowhere but beside the key, in the
    Secret that the pod waits for, both read at once: an agent that starts
    without its address, or with another's, gives the key to another server."""
    name = key_secret_of(found)
    [agent] = pod_of(found)["containers"]
    [url] = [v for v in agent["env"] if v["name"] == "API_URL"]
    said = {"name": name, "key": "api-url"}
    assert url == {"name": "API_URL", "valueFrom": {"secretKeyRef": said}}
    if ("Secret", said["name"]) not in found:
        return None  # it is in a Secret of a person's
    held = found["Secret", said["name"]]["data"]["api-url"]
    address = base64.b64decode(held).decode()
    assert address and address not in json.dumps(found["Deployment", AGENT])
    return address


def check_the_address_comes_with_the_key():
    found = render(**GIVEN)
    assert address_of(found) == GIVEN["apiUrl"]
    # The agent reads it at start: another one is another pod.
    other = render(enrollmentKey=KEY, apiUrl=OURS, apiCa=PEM)
    assert address_of(other) == OURS
    assert found["Deployment", AGENT] != other["Deployment", AGENT]
    assert address_of(render(existingKeySecret="shop-key", apiCa=PEM)) is None


def check_the_two_secrets():
    found = render(**GIVEN)
    held = found["Secret", "fivenines-key"]["data"]
    assert base64.b64decode(held.pop("key")).decode() == KEY and [*held] == ["api-url"]
    kept = found["Secret", AGENT]
    # Without the field that the agent fills, or an upgrade would empty it, and
    # without the key, which the answers to the agent's writes would show.
    assert kept["data"] == MARK
    # An uninstall leaves it, and with it what the cluster is known by.
    assert kept["metadata"]["annotations"] == {"helm.sh/resource-policy": "keep"}

    found = render(existingKeySecret="shop-key")
    assert ("Secret", "fivenines-key") not in found
    assert key_secret_of(found) == "shop-key"
    assert pod_of(found)["volumes"][1]["secret"]["secretName"] == AGENT


def check_the_blanks_around_the_key_are_not_the_key():
    """--set-file gives the line break that ends the file."""
    wanted = render(**GIVEN)["Secret", "fivenines-key"]
    for key in (f"{KEY}\n", f"{KEY}\r\n", f" {KEY} "):
        found = render(**{**GIVEN, "enrollmentKey": key})
        assert found["Secret", "fivenines-key"] == wanted
    found = render(enrollmentKey="\n", existingKeySecret="shop-key")
    assert ("Secret", "fivenines-key") not in found


def _shown(done):
    """The planted values that a command wrote, whatever their spelling."""
    text = TIME.sub("", done.stdout + done.stderr)
    coded = base64.b64encode(PLANTED.encode()).decode()
    return [it for it in (PLANTED, coded, str(NUMBER)) if it in text]


def _private_keys():
    """Files that hold one, alone or on either side of a certificate."""
    for kind in ("", "RSA ", "EC ", "ENCRYPTED "):
        end = f"{kind}PRIVATE KEY-----\n"
        private = f"-----BEGIN {end}{PLANTED}\n-----END {end}"
        yield from (private, PEM + private, private + PEM)


def check_no_private_key_goes_in_the_config_map():
    """Whoever reads the ConfigMaps of the namespace would read it."""
    for wrong in _private_keys():
        said = refused(enrollmentKey=KEY, apiUrl=OURS, apiCa=wrong)
        assert "apiCa holds a private key." in said, wrong
        assert "no certificate" not in said, wrong
    said = refused(enrollmentKey=KEY, apiUrl=OURS, apiCa="ca.pem")
    assert "apiCa holds no certificate." in said


def _trusted():
    """Files that hold what "openssl x509 -trustout" writes, alone or on either
    side of an ordinary certificate."""
    end = "TRUSTED CERTIFICATE-----\n"
    trusted = f"-----BEGIN {end}{PLANTED}\n-----END {end}"
    return trusted, PEM + trusted, trusted + PEM


def check_an_authority_that_the_agent_cannot_read_is_refused():
    """The pod would start again and again."""
    for wrong in _trusted():
        said = refused(enrollmentKey=KEY, apiUrl=OURS, apiCa=wrong)
        assert "apiCa holds a TRUSTED CERTIFICATE, which the agent" in said, wrong
        # It takes the first of a file, and says nothing of the others.
        command = "one certificate at a time: openssl x509 -in ca.pem -out plain.pem"
        assert command in said, wrong


def check_a_time_is_not_a_value_shown():
    """Helm 3.22 was seen to write NUMBER in the nanoseconds of one."""
    for time_ in (
        f"2027-01-01 18:28:33.{NUMBER}12 +0000 UTC m=+0.028261282",
        f"2027-01-01 18:28:33 -0300 -03 m=+0.0{NUMBER}1",
    ):
        for end, shown in (("", []), (f": {NUMBER} is no text", [str(NUMBER)])):
            line = f"upgrade.go:164: {time_} [debug] preparing{end}\n"
            assert _shown(subprocess.CompletedProcess([], 1, "", line)) == shown


def check_a_refusal_never_repeats_what_it_refuses():
    """Helm repeats a value that a pattern of the schema refuses."""
    proxy = f"http://shop:{PLANTED}@proxy.example.com:3128"
    cases = [
        {"enrollmentKey": PLANTED, "existingKeySecret": "shop-key"},
        {"enrollmentKey": PLANTED, "existingKeySecret": AGENT},
        {"apiUrl": f"https://{PLANTED}", "existingKeySecret": "shop-key"},
        {"enrollmentKey": PLANTED},
        {**GIVEN, "enrollmentKey": PLANTED, "kubeletInsecureSkipVerify": "no"},
        {**GIVEN, "enrollmentKey": PLANTED, "image": {"digest": "none at all"}},
        {"enrollmentKey": PLANTED, "apiUrl": OURS, "apiCa": "ca.pem"},
        {"enrolmentKey": PLANTED},
        {"httpsProxy": proxy},
    ]
    for wrong in ("%s x", "x\n%s", "%s\u00e9", "%s\0", "\ufeff%s"):
        cases.append({**GIVEN, "enrollmentKey": wrong % PLANTED})
    for wrong in (PLANTED, *_private_keys(), *_trusted()):
        cases.append({"enrollmentKey": KEY, "apiUrl": OURS, "apiCa": wrong})
    for name in ("enrollmentKey", "apiCa", "httpsProxy", "apiUrl"):
        for wrong in (NUMBER, [PLANTED], {"a": PLANTED}, {PLANTED: 1}):
            cases.append({**GIVEN, name: wrong})
    commands = (
        ("template", AGENT, CHART),
        ("install", "another", CHART),
        ("upgrade", AGENT, CHART),
        ("upgrade", AGENT, CHART, "--debug"),
        ("lint", "--strict", CHART),
    )
    with installed(**GIVEN) as environ:

        def look(values):
            for command in commands:
                done = helm(*command, environ=environ, **values)
                said = done.stdout + done.stderr
                assert _shown(done) == [], (command, values, said)
                # What a template refuses, "lint" says and goes on.
                assert done.returncode or command[0] == "lint", (command, values)
                assert "unreachable" not in done.stderr

        with concurrent.futures.ThreadPoolExecutor(4) as side_by_side:
            list(side_by_side.map(look, cases))


def check_an_answer_never_shows_the_key():
    """An install's and an upgrade's, their notes included. The Secret that
    holds it is there because nothing is installed for real: tests/
    kubernetes_install.py looks at what a real one says."""
    values = {
        "enrollmentKey": f"{PLANTED}\n",
        "apiCa": PEM,
        "apiUrl": OURS,
        "kubeletInsecureSkipVerify": True,
    }
    with installed(**GIVEN) as environ:
        for command in (("install", "another"), ("upgrade", AGENT)):
            done = helm(*command, CHART, "--dry-run=client", environ=environ, **values)
            assert done.returncode == 0, done.stderr
            coded = base64.b64encode(PLANTED.encode()).decode()
            there = f'\n  key: "{coded}"\n'
            assert done.stdout.count(there) == 1
            done.stdout = done.stdout.replace(there, "")
            assert _shown(done) == []
            notes = done.stdout.partition("\nNOTES:\n")[2]
            assert "kubectl -n shop delete secret" in notes
            assert "certificates of the kubelets are not checked" in notes


def _readme():
    text = (ROOT / "kubernetes/chart/README.md").read_text(encoding="utf-8")
    return text, " ".join(text.split())


def check_the_readme_names_what_shows_the_key():
    """Helm's own answers that hold it, whatever the chart does."""
    said = _readme()[1]
    shown = said.partition("The key stays valid")[2].partition("## ")[0]
    dry = ["upgrade", AGENT, CHART, "--dry-run=client"]
    with installed(enrollmentKey=PLANTED, apiUrl=OURS) as environ:
        for command, name in (
            (["get", "values", AGENT], "`helm get values`"),
            (["get", "manifest", AGENT], "`helm get manifest`"),
            (dry, "`--dry-run`"),
            ([*dry, "-o", "json"], "`-o json`"),
            ([*dry, "-o", "yaml"], "`-o yaml`"),
            (["status", AGENT, "-o", "json"], "`helm status`"),
        ):
            done = helm(*command, environ=environ)
            assert done.returncode == 0, done.stderr
            assert _shown(done) and name in shown, command
        done = helm("status", AGENT, environ=environ)
        assert done.returncode == 0 and _shown(done) == [], done.stderr


def _upgrade():
    """The README's command, for the chart of this repository."""
    [said] = re.findall(r"(?m)^    (helm upgrade (?:.*\\\n)*.*)$", _readme()[0])
    program, *command = shlex.split(said.replace("\\\n", " "))
    assert command[:2] == ["upgrade", AGENT] and command[2].startswith("oci://")
    command[2] = CHART
    command[command.index("--namespace") + 1] = "shop"
    return command


def check_the_key_gives_way_to_a_secret_of_ones_own():
    """What a person is told to do when the chart refuses both, to the end."""
    more = ["--dry-run=client", "--output=json", "--set", "existingKeySecret=shop-key"]
    with installed(enrollmentKey=KEY, apiUrl=OURS) as environ:
        done = helm(*_upgrade(), *more, environ=environ)
        assert done.returncode, "it was not refused"
        told = r"keep (--\S+) and add ((?:--set \S+= )+)once"
        [(keep, add)] = re.findall(told, done.stderr)
        add = add.strip()
        assert keep in _upgrade()
        # Without the key alone, two addresses would be given.
        done = helm(*_upgrade(), *more, "--set", "enrollmentKey=", environ=environ)
        assert 'in the field "api-url", then add --set apiUrl=' in done.stderr
        assert f"`--set existingKeySecret=NAME {add}`" in _readme()[1]
        done = helm(*_upgrade(), *more, *add.split(), environ=environ)
        assert done.returncode == 0, done.stderr
    release = json.loads(done.stdout)
    found = objects(release["manifest"])
    assert address_of(found) is None
    assert ("Secret", "fivenines-key") not in found
    assert key_secret_of(found) == "shop-key"
    assert KEY not in json.dumps(release["config"])


def check_an_upgrade_keeps_what_the_install_was_given():
    """Without the option, Helm forgets it all as soon as one value is given."""
    command = _upgrade()
    more = ["--dry-run=client", "--output=json"]
    tag = {"image": {"tag": "9.9.9"}}
    with installed(enrollmentKey=KEY, apiUrl=OURS) as environ:
        for given in ({}, tag):
            done = helm(*command, *more, environ=environ, **given)
            assert done.returncode == 0, done.stderr
            found = objects(json.loads(done.stdout)["manifest"])
            assert address_of(found) == OURS
        # What the messages and the README say. The address of a server of one's
        # own is never replaced by another without a word.
        command.remove("--reset-then-reuse-values")
        for given, missing in (
            (tag, "No enrollment key"),
            ({**tag, "enrollmentKey": KEY}, "No server address"),
        ):
            done = helm(*command, *more, environ=environ, **given)
            assert done.returncode and missing in done.stderr, given
            assert "To upgrade, add --reset-then-reuse-values" in done.stderr
        # Without any value, Helm keeps them all by itself.
        done = helm(*command, *more, environ=environ)
        assert address_of(objects(json.loads(done.stdout)["manifest"])) == OURS


def check_the_settings():
    assert environ_of(render(**GIVEN)) == {
        "API_URL": None,
        "CHART_VERSION": "0.0.0",
    }
    found = render(
        enrollmentKey=KEY,
        clusterName='shop "1", 007',
        apiUrl=OURS,
        apiCa=PEM,
        httpsProxy="http://proxy.example.com:3128",
        kubeletInsecureSkipVerify=True,
    )
    assert environ_of(found) == {
        "CHART_VERSION": "0.0.0",
        "CLUSTER_NAME": 'shop "1", 007',
        "API_URL": None,
        "API_CA_FILE": "/etc/fivenines/ca/ca.crt",
        "HTTPS_PROXY": "http://proxy.example.com:3128",
        "KUBELET_INSECURE_SKIP_VERIFY": "true",
    }
    assert found["ConfigMap", "fivenines-agent-ca"]["data"] == {"ca.crt": PEM}
    [agent] = pod_of(found)["containers"]
    [mount] = [m for m in agent["volumeMounts"] if m["name"] == "authorities"]
    assert mount["mountPath"] == "/etc/fivenines/ca" and mount["readOnly"]
    # The agent reads them at start: other ones are another pod.
    other = render(enrollmentKey=KEY, apiUrl=OURS, apiCa=PEM + PEM)
    annotations = [
        it["Deployment", AGENT]["spec"]["template"]["metadata"]["annotations"]
        for it in (found, other)
    ]
    assert annotations[0] != annotations[1]


def check_an_authority_is_kept_byte_for_byte():
    """Whatever `openssl s_client -showcerts` leaves around it: a first line
    that starts with a blank is not the block's indentation."""
    for more in (" 0 s:CN = shop\n   i:CN = shop: ca\n", "\n", "# 1\n\n  two\n"):
        found = render(enrollmentKey=KEY, apiUrl=OURS, apiCa=more + PEM)
        kept = found["ConfigMap", "fivenines-agent-ca"]["data"]["ca.crt"]
        assert kept.encode() == (more + PEM).encode()


def check_the_image():
    image = {
        "repository": "registry.example.com/fivenines",
        "tag": "1.2.3",
        "pullPolicy": "Always",
    }
    for more, end in (({}, ""), ({"digest": DIGEST}, f"@{DIGEST}")):
        found = render(
            **GIVEN,
            image={**image, **more},
            imagePullSecrets=[{"name": "registry"}],
        )
        pod = pod_of(found)
        assert pod["containers"][0]["image"] == f"{image['repository']}:1.2.3{end}"
        assert pod["containers"][0]["imagePullPolicy"] == "Always"
        assert pod["imagePullSecrets"] == [{"name": "registry"}]


def check_a_release():
    """The two files that a release publishes run the image it published, by its
    digest, and the chart keeps to it unless a person says otherwise."""
    ours = "registry.example.com/agent"
    with tempfile.TemporaryDirectory() as directory:
        chart = Path(directory) / "chart"
        script = ROOT / "ci/kubernetes-chart.sh"
        for image, version, digest, why in (
            (ours, "1.2.3", DIGEST, "not registry.example.com/agent:1.2.3@"),
            (ours, "1.2", DIGEST, "1.2 is not a release version"),
            (ours, "1.2.3-rc1", DIGEST, "1.2.3-rc1 is not a release version"),
            (ours, "1.2.3\n4.5.6", DIGEST, "is not a release version"),
            (ours, "1.2.3", "", " is not the digest of an image"),
            (ours, "1.2.3", DIGEST[:-1], "is not the digest of an image"),
            (ours, "1.2.3", DIGEST.upper(), "is not the digest of an image"),
        ):
            args = ["sh", str(script), "release", image, version, digest, directory]
            done = subprocess.run(args, capture_output=True, text=True, timeout=60)
            assert done.returncode == 1 and why in done.stdout, (version, digest)

        values = (ROOT / "kubernetes/chart/values.yaml").read_text(encoding="utf-8")
        repository = yaml.safe_load(values)["image"]["repository"]
        args = ["sh", str(script), "release", repository, "1.2.3", DIGEST, directory]
        subprocess.run(args, check=True, timeout=60)
        made = Path(directory) / "fivenines-agent-1.2.3.tgz"
        wanted = f"{repository}:1.2.3@{DIGEST}"
        text = (Path(directory) / "kubernetes.yaml").read_text(encoding="utf-8")
        assert image_of(text) == wanted
        assert "image-digest" not in text
        shown = helm("show", "chart", str(made)).stdout
        assert f"fivenines.io/image-digest: {DIGEST}\n" in shown

        # A job that runs again on the same commit makes the same package. Not
        # with Helm 3, which writes the date of the day.
        if helm("version", "--short").stdout.startswith("v4."):
            before = made.read_bytes()
            time.sleep(2)
            subprocess.run(args, check=True, timeout=60)
            assert made.read_bytes() == before

        def image(chart=made, **image):
            done = helm("template", AGENT, str(chart), **GIVEN, image=image)
            return image_of(done.stdout) if done.returncode == 0 else done.stderr

        other = "sha256:" + "b" * 64
        copy = "registry.example.com/copy"
        assert image() == wanted
        # A mirror that keeps the digests is all there is to say.
        assert image(repository=copy) == f"{copy}:1.2.3@{DIGEST}"
        # One that changes them: its tag alone is believed.
        assert image(repository=copy, digest="none") == f"{copy}:1.2.3"
        # The release's digest is not another tag's.
        assert image(tag="9.9.9") == f"{repository}:9.9.9"
        assert image(digest=other) == f"{repository}:1.2.3@{other}"
        for wrong in ("NONE", "sha256:", DIGEST[:-1], DIGEST + "0", f"x{DIGEST}"):
            assert "digest" in image(digest=wrong), wrong
            assert repository not in image(digest=wrong), wrong

        # Never the tag alone without a word: a chart that somebody packaged
        # otherwise, or a damaged one, gives nothing.
        shutil.copytree(ROOT / "kubernetes/chart", chart)
        said = (chart / "Chart.yaml").read_text().replace("0.0.0", "1.2.3")
        line = "annotations:\n  fivenines.io/image-digest: "
        for more in ("", line + "none\n", line + DIGEST[:-1] + "\n", line + '""\n'):
            (chart / "Chart.yaml").write_text(said + more)
            assert "does not say the digest" in image(chart), more
            assert image(chart, digest="none") == f"{repository}:1.2.3"
        (chart / "Chart.yaml").write_text(said + line + DIGEST + "\n")
        assert image(chart) == wanted


def notes(*options, there=None, **values):
    """What an install says at its end; `there`: what the Secrets of these names
    hold in the namespace "monitoring"."""
    there = {AGENT: {}, "fivenines-key": {}} | {
        name: {
            "data": {k: base64.b64encode(v.encode()).decode() for k, v in it.items()}
        }
        for name, it in (there or {}).items()
    }
    with tempfile.TemporaryDirectory() as directory:
        # Helm 3 shows them with a cluster alone: here they are a value, and so
        # is what they look up.
        chart = shutil.copytree(ROOT / "kubernetes/chart", Path(directory) / "chart")
        (chart / "values.schema.json").unlink()
        text = (chart / "templates/NOTES.txt").read_text(encoding="utf-8")
        lookup = 'lookup "v1" "Secret" .Release.Namespace '
        assert text.count("lookup ") == text.count(lookup) == 2
        text = text.replace(lookup, "index .Values.there ")
        text = '{{ define "notes" }}' + text + "{{ end }}"
        text += 'said: {{ include "notes" . | quote }}'
        (chart / "templates/notes.yaml").write_text(text, encoding="utf-8")
        args = ["--namespace=monitoring", "--show-only=templates/notes.yaml", *options]
        values = {"apiUrl": "" if "existingKeySecret" in values else OURS, **values}
        done = helm("template", AGENT, str(chart), *args, there=there, **values)
    assert done.returncode == 0, done.stderr
    assert _shown(done) == []
    return yaml.safe_load(done.stdout)["said"]


def check_the_notes_say_when_the_key_will_not_serve():
    """An agent that has a secret goes on with it, even refused. The secret and
    the key are planted: notes() looks for them."""
    kept = {"kept_for": AGENT, "secret": PLANTED}
    ours, used = {AGENT: kept}, {"fivenines-key": {"key": PLANTED}}
    own = {"existingKeySecret": "shop-key"}
    key, other = {"enrollmentKey": PLANTED}, {"enrollmentKey": f"{PLANTED}-2"}
    for wanted, there, *options, values in (
        (False, {}, key),
        (False, {AGENT: {"kept_for": AGENT}}, key),
        (False, {AGENT: {**kept, "secret": ""}}, key),
        # The Secret that an uninstall leaves.
        (True, ours, key),
        (True, ours, own),
        # An upgrade that keeps the key, or gives the same one again.
        (False, ours | used, "--is-upgrade", key),
        (False, ours | used, "--is-upgrade", {"enrollmentKey": f"{PLANTED}\n"}),
        (True, ours | used, "--is-upgrade", other),
        (True, ours, "--is-upgrade", key),
        (False, used, "--is-upgrade", other),
        # What a Secret of a person's held before, nobody knows.
        (False, ours | used, "--is-upgrade", own),
    ):
        said = notes(*options, there=there, **values)
        assert said.count(GOES_ON) == wanted, (there, options, values)
        assert said.count("New key") == wanted
        # The last thing they say.
        assert not wanted or said.partition(GOES_ON)[2].count("\n") <= 1


def check_the_notes_never_take_a_namespace_away():
    """It may hold other applications, and their volumes."""
    said = notes(enrollmentKey=KEY)
    assert 'change it to "-n monitoring"' in said
    assert "change it to" not in notes("--namespace=fivenines", enrollmentKey=KEY)
    assert re.findall(r"(?m)^ +(kubectl .*)$", said) == [
        f"kubectl -n monitoring logs deployment/{AGENT}",
        f"kubectl -n monitoring delete secret {AGENT}",
    ]
    assert "namespace" not in said.partition("helm uninstall")[2]


def check_a_name_that_yaml_reads_as_something_else():
    """Kubernetes takes them, as text alone."""
    for name in ("123", "true", "null"):
        found = render(name, existingKeySecret=name, priorityClassName=name, apiCa=PEM)
        places = [item["metadata"].get("namespace", name) for item in found.values()]
        for kind in ("RoleBinding", "ClusterRoleBinding"):
            places += [who["namespace"] for who in found[kind, AGENT]["subjects"]]
        pod = pod_of(found)
        places += [pod["priorityClassName"]]
        places += [key_secret_of(found)]
        address_of(found)
        assert set(places) == {name}, places
        image = {"repository": name, "digest": "none"}
        [agent] = pod_of(render(**GIVEN, image=image))["containers"]
        assert agent["image"] == f"{name}:0.0.0"


def check_the_architectures():
    """What a person gives is added to the rule, but for other terms, which
    replace it. The pod stays on Linux in each case: a Windows node is amd64
    too."""
    required = "requiredDuringSchedulingIgnoredDuringExecution"
    preferred = "preferredDuringSchedulingIgnoredDuringExecution"
    ours = ARCHITECTURES["nodeAffinity"]
    away = {required: [{"topologyKey": "kubernetes.io/hostname"}]}
    liked = [{"weight": 1, "preference": {"matchExpressions": []}}]
    own = {
        "nodeSelectorTerms": [
            {"matchExpressions": [{"key": "shop", "operator": "Exists"}]}
        ]
    }
    for given, wanted in (
        ({}, ARCHITECTURES),
        ({"podAntiAffinity": away}, {"podAntiAffinity": away, "nodeAffinity": ours}),
        (
            {"nodeAffinity": {preferred: liked}},
            {"nodeAffinity": {**ours, preferred: liked}},
        ),
        ({"nodeAffinity": {required: own}}, {"nodeAffinity": {required: own}}),
        (None, None),
    ):
        pod = pod_of(render(**GIVEN, affinity=given))
        assert pod.get("affinity") == wanted, given
        assert pod["nodeSelector"] == LINUX, given
    pod = pod_of(render(**GIVEN))
    assert (pod["affinity"], pod["nodeSelector"]) == (ARCHITECTURES, LINUX)


def check_where_the_pod_goes():
    pod = pod_of(
        render(
            **GIVEN,
            nodeSelector={"shop": "1"},
            tolerations=[],
            priorityClassName="shop-critical",
            podSecurityContext={"fsGroup": None},
        )
    )
    assert pod["nodeSelector"] == {**LINUX, "shop": "1"}
    assert pod["tolerations"] == []
    assert pod["priorityClassName"] == "shop-critical"
    assert "fsGroup" not in pod["securityContext"]
    assert pod["securityContext"]["runAsNonRoot"] is True


def check_what_is_refused():
    assert "--set enrollmentKey=KEY" in refused()
    assert "not both" in refused(enrollmentKey=KEY, existingKeySecret="shop-key")
    said = refused(existingKeySecret="shop-key", apiUrl=OURS)
    assert "not both" in said and 'in the field "api-url"' in said
    # No address stands for one that is missing.
    for missing in ({}, {"apiUrl": ""}, {"apiUrl": " \n"}, {"apiCa": PEM}):
        said = refused(enrollmentKey=KEY, **missing)
        assert "No server address." in said and "--set apiUrl=https" in said, missing
    said = refused(existingKeySecret=AGENT)
    assert "--set existingKeySecret=NAME" in said and "another one" in said
    # A name written wrong would be a setting that does nothing.
    assert "apiURL" in refused(**GIVEN, apiURL="https://example.com")
    assert "enrollmentKey" in refused(enrollmentKey="two words")
    # The file of --set-file ends with a line break, and nothing else is one.
    assert "--set enrollmentKey=KEY" in refused(enrollmentKey=" \n")
    wrong = refused(**GIVEN, kubeletInsecureSkipVerify="no")
    assert "kubeletInsecureSkipVerify" in wrong


def main():
    checks = [check for name, check in globals().items() if name.startswith("check_")]
    for check in checks:
        check()
        print("ok", check.__name__)
    print(helm("version", "--short").stdout.strip(), len(checks), "checks")


if __name__ == "__main__":
    main()
